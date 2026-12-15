"""control-plane agent.

Berjalan di setiap VM (bersama Traefik). Tugasnya:
  1. Mendaftar sendiri ke server (enroll token) -> mendapat token node unik.
  2. Melaporkan info host + SEMUA container (beserta label, port, network) secara berkala
     dan seketika saat ada event docker (start/stop/destroy).
  3. Mengambil dynamic config Traefik dari server dan menulisnya ke file provider Traefik
     (ditulis atomik). Bila server mati, file terakhir tetap dipakai Traefik.
  4. Memperbarui container Traefik bila admin memintanya di server (lihat traefik_update).
  5. Menjalankan cloudflared bila tunnel node diaktifkan di server (lihat tunnel).
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml

from . import __version__
from .collector import collect_containers, host_info
from .traefik_update import TraefikUpdater, UpdateError
from .tunnel import TunnelRunner, tunnel_port

log = logging.getLogger("cp-agent")


def _env_bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class AgentConfig:
    server_url: str = field(default_factory=lambda: os.environ.get("CP_SERVER_URL", "http://localhost:8040").rstrip("/"))
    enroll_token: str = field(default_factory=lambda: os.environ.get("CP_ENROLL_TOKEN", ""))
    node_name: str = field(default_factory=lambda: os.environ.get("CP_NODE_NAME") or socket.gethostname())
    internal_ip: str = field(default_factory=lambda: os.environ.get("CP_INTERNAL_IP", ""))
    public_ip: str = field(default_factory=lambda: os.environ.get("CP_PUBLIC_IP", ""))
    detect_public_ip: bool = field(default_factory=lambda: _env_bool("CP_DETECT_PUBLIC_IP", False))
    http_port: int = field(default_factory=lambda: int(os.environ.get("CP_HTTP_PORT") or 80))
    https_port: int = field(default_factory=lambda: int(os.environ.get("CP_HTTPS_PORT") or 443))
    docker_network: str = field(default_factory=lambda: os.environ.get("CP_DOCKER_NETWORK", "proxy"))
    traefik_file: Path = field(default_factory=lambda: Path(os.environ.get("CP_TRAEFIK_FILE", "/etc/traefik/dynamic/control-plane.yml")))
    state_dir: Path = field(default_factory=lambda: Path(os.environ.get("CP_STATE_DIR", "/var/lib/cp-agent")))
    interval: int = field(default_factory=lambda: int(os.environ.get("CP_INTERVAL", "15")))
    verify_tls: bool = field(default_factory=lambda: _env_bool("CP_VERIFY_TLS", True))


class Agent:
    def __init__(self, cfg: AgentConfig, docker_client=None, http: httpx.Client | None = None):
        self.cfg = cfg
        self.docker = docker_client
        self.http = http or httpx.Client(base_url=cfg.server_url, timeout=20, verify=cfg.verify_tls)
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.cfg.state_dir.mkdir(parents=True, exist_ok=True)
        self._public_ip_cache: tuple[float, str] = (0.0, "")
        self.updater = TraefikUpdater(docker_client, (cfg.http_port, cfg.https_port)) \
            if hasattr(docker_client, "api") else None
        self.tunnel = TunnelRunner(docker_client) if hasattr(docker_client, "api") else None
        self._tunnel_error = ""

    # ---------- state lokal ----------
    @property
    def _token_file(self) -> Path:
        return self.cfg.state_dir / "node-token"

    @property
    def _hash_file(self) -> Path:
        return self.cfg.state_dir / "applied-hash"

    @property
    def _update_file(self) -> Path:
        return self.cfg.state_dir / "traefik-update.json"

    def _update_result(self) -> dict:
        try:
            return json.loads(self._read(self._update_file) or "{}")
        except ValueError:
            return {}

    def _applied_hash(self) -> str:
        # File config hilang (mis. volume diganti) -> anggap belum diterapkan supaya ditulis ulang
        return self._read(self._hash_file) if self.cfg.traefik_file.exists() else ""

    def _read(self, p: Path) -> str:
        return p.read_text().strip() if p.exists() else ""

    def _write_secret(self, p: Path, value: str) -> None:
        p.write_text(value)
        p.chmod(0o600)

    # ---------- deteksi IP ----------
    def detect_internal_ip(self) -> str:
        if self.cfg.internal_ip:
            return self.cfg.internal_ip
        # IP yang dipakai untuk menuju server; bila loopback (server di host yang sama),
        # pakai IP dari default route.
        for target in (urlparse(self.cfg.server_url).hostname or "", "10.255.255.255", "8.8.8.8"):
            if not target:
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect((target, 80))  # UDP: tidak benar-benar mengirim paket
                    ip = s.getsockname()[0]
            except OSError:
                continue
            if not ip.startswith("127."):
                return ip
        return ""

    def detect_public_ip(self) -> str:
        if self.cfg.public_ip or not self.cfg.detect_public_ip:
            return self.cfg.public_ip
        at, ip = self._public_ip_cache
        if time.time() - at < 600:
            return ip
        try:
            ip = httpx.get("https://api.ipify.org", timeout=5).text.strip()
        except httpx.HTTPError:
            log.warning("gagal mendeteksi IP publik")
        self._public_ip_cache = (time.time(), ip)
        return ip

    # ---------- komunikasi server ----------
    def register(self) -> str:
        if not self.cfg.enroll_token:
            raise RuntimeError("CP_ENROLL_TOKEN belum di-set dan belum ada token node")
        r = self.http.post("/api/agent/register", json={"name": self.cfg.node_name},
                           headers={"Authorization": f"Bearer {self.cfg.enroll_token}"})
        r.raise_for_status()
        data = r.json()
        self._write_secret(self._token_file, data["token"])
        log.info("terdaftar sebagai node '%s' (id=%s, status=%s)", self.cfg.node_name, data["node_id"], data["status"])
        return data["token"]

    def token(self) -> str:
        return self._read(self._token_file) or self.register()

    def _auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token()}"}

    def build_report(self) -> dict:
        return {
            "agent_version": __version__,
            "internal_ip": self.detect_internal_ip(),
            "public_ip": self.detect_public_ip(),
            "docker_network": self.cfg.docker_network,
            "applied_hash": self._applied_hash(),
            "host": {**host_info(self.docker), "http_port": self.cfg.http_port, "https_port": self.cfg.https_port,
                     "features": ["traefik-update"] + (["tunnel"] if self.tunnel else []),
                     "traefik_update": self._update_result(),
                     "tunnel_port": tunnel_port(self.docker.api) if self.tunnel else 0,
                     "tunnel_error": self._tunnel_error},
            "containers": collect_containers(self.docker),
        }

    def sync_once(self) -> None:
        report = self.build_report()
        r = self.http.post("/api/agent/report", json=report, headers=self._auth())
        if r.status_code == 401:
            log.warning("token node ditolak server, mendaftar ulang")
            self._token_file.unlink(missing_ok=True)
            r = self.http.post("/api/agent/report", json=report, headers=self._auth())
        if r.status_code == 403:  # dinonaktifkan, atau nama node dipakai agent lain
            log.warning("server menolak laporan: %s", r.json().get("detail", ""))
            return
        r.raise_for_status()
        data = r.json()
        if data["status"] != "approved":
            log.info("node berstatus '%s', menunggu approval admin di server", data["status"])
            return
        if data["config_hash"] != report["applied_hash"]:
            self.apply_config()
            self.wake.set()  # lapor ulang segera supaya server tahu config sudah diterapkan
        self.maybe_update_traefik(data.get("traefik") or {})
        if isinstance(data.get("tunnel"), dict):  # server lama tidak mengirimnya: biarkan cloudflared apa adanya
            self.apply_tunnel(str(data["tunnel"].get("token") or ""))

    def apply_tunnel(self, token: str) -> None:
        if self.tunnel is None:
            return
        before = self._tunnel_error
        try:
            if done := self.tunnel.ensure(token):
                log.info("cloudflared %s", done)
            self._tunnel_error = ""
        except Exception as e:
            self._tunnel_error = str(e)[:300]
            if self._tunnel_error != before:
                log.error("cloudflared: %s", e)
        if self._tunnel_error != before:
            self.wake.set()  # kabarkan server segera

    def maybe_update_traefik(self, want: dict) -> None:
        """Jalankan permintaan update Traefik dari server, sekali per permintaan, juga bila gagal."""
        request, image = str(want.get("request") or ""), str(want.get("image") or "")
        if not request or not image or self.updater is None or self._update_result().get("request") == request:
            return
        result = {"request": request, "image": image, "from": "", "state": "failed", "error": "",
                  "at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())}
        # Dicatat dulu: bila agent mati di tengah jalan, permintaan ini tidak diulang terus
        self._update_file.write_text(json.dumps(result | {"error": "agent berhenti di tengah update"}))
        try:
            result["from"] = self.updater.current()
            self.updater.update(image)
            result["state"] = "ok"
        except UpdateError as e:
            result["error"] = str(e)
        except Exception as e:
            result["error"] = f"{type(e).__name__}: {e}"[:300]
            log.exception("update Traefik gagal")
        result["at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        self._update_file.write_text(json.dumps(result))
        self.wake.set()

    def apply_config(self) -> None:
        r = self.http.get("/api/agent/config", headers=self._auth())
        r.raise_for_status()
        data = r.json()
        self.write_traefik_file(data["config"])
        self._hash_file.write_text(data["hash"])
        log.info("config Traefik diperbarui (hash %s, %d router)", data["hash"][:12],
                 len(data["config"].get("http", {}).get("routers", {})))

    def write_traefik_file(self, config: dict) -> None:
        path = self.cfg.traefik_file
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        header = "# Dikelola oleh control-plane agent. JANGAN diedit manual, ubah lewat server.\n"
        # Bisa memuat private key sertifikat, jadi hanya pemilik (root) yang boleh membaca
        tmp.unlink(missing_ok=True)
        tmp.touch(mode=0o600)
        tmp.write_text(header + yaml.safe_dump(config or {}, sort_keys=False, allow_unicode=True))
        os.replace(tmp, path)  # atomik: Traefik tidak pernah membaca file setengah jadi

    # ---------- loop ----------
    def watch_docker_events(self) -> None:
        """Bangunkan loop utama saat ada perubahan container."""
        while not self.stop.is_set():
            try:
                for ev in self.docker.events(decode=True, filters={"type": "container"}):
                    if ev.get("Action") in {"start", "die", "destroy", "create", "rename", "update"}:
                        self.wake.set()
                    if self.stop.is_set():
                        return
            except Exception as e:
                log.warning("stream event docker terputus: %s", e)
                self.stop.wait(5)

    def watch_server(self) -> None:
        """Long-poll ke server: bangunkan loop utama begitu config diubah di server."""
        while not self.stop.is_set():
            try:
                r = self.http.get("/api/agent/wait", params={"hash": self._applied_hash(), "timeout": 25},
                                  headers=self._auth(), timeout=40)
                if r.status_code == 200 and r.json().get("changed"):
                    self.wake.set()
                    self.stop.wait(2)  # beri waktu loop utama menerapkan config
                elif r.status_code != 200:
                    self.stop.wait(5)
            except Exception as e:
                log.debug("long-poll terputus: %s", e)
                self.stop.wait(5)

    def run(self) -> None:
        log.info("cp-agent %s -> %s (node=%s)", __version__, self.cfg.server_url, self.cfg.node_name)
        if self.updater is not None:
            try:
                self.updater.recover()
            except Exception as e:
                log.error("pemulihan update Traefik gagal: %s", e)
        threading.Thread(target=self.watch_docker_events, daemon=True, name="docker-events").start()
        threading.Thread(target=self.watch_server, daemon=True, name="server-watch").start()
        backoff = 1
        while not self.stop.is_set():
            try:
                self.sync_once()
                backoff = 1
                timeout = self.cfg.interval
            except Exception as e:
                log.error("sync gagal: %s (Traefik tetap memakai config terakhir)", e)
                timeout = min(backoff, 60)
                backoff *= 2
            self.wake.wait(timeout=timeout)
            self.wake.clear()
            time.sleep(0.5)  # gabungkan event docker yang datang beruntun


def main() -> None:
    logging.basicConfig(level=os.environ.get("CP_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    import docker

    agent = Agent(AgentConfig(), docker_client=docker.from_env())

    def _stop(*_):
        agent.stop.set()
        agent.wake.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    agent.run()


if __name__ == "__main__":
    main()
