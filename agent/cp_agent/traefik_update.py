"""Update Traefik di VM ini atas permintaan admin di server.

Container Traefik dibuat ulang dari image baru dengan setelan yang sama persis (command, volume, network, label
compose). Bila container baru tidak tetap jalan atau port-nya tidak menjawab, container lama dipasang lagi.
Hanya image resmi `traefik:vX.Y.Z` yang diterima, jadi server tidak bisa menyuruh agent menjalankan image lain.
"""
from __future__ import annotations

import logging
import re
import socket
import time
from typing import Any

log = logging.getLogger("cp-agent")
NAME = "cp-traefik"
OLD = f"{NAME}-sebelum-update"  # container lama selama update; dipakai lagi bila update gagal
IMAGE = re.compile(r"traefik:(v\d+\.\d+\.\d+)")
STEADY = 5  # detik container baru harus tetap jalan dengan port terbuka
WAIT = 45  # detik paling lama menunggu container baru siap


class UpdateError(RuntimeError):
    pass


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _find(api, name: str) -> dict | None:
    try:
        return api.inspect_container(name)
    except Exception as e:  # docker.errors.NotFound, tanpa perlu meng-import docker di tes
        if getattr(getattr(e, "response", None), "status_code", None) == 404 or type(e).__name__ == "NotFound":
            return None
        raise


def clone_args(old: dict, old_image: dict, image: str) -> dict[str, Any]:
    """Argumen create_container untuk container yang sama, tetapi dari image baru.

    Env, label, entrypoint, dan cmd bawaan image lama dibuang supaya bawaan image baru yang dipakai, misalnya label
    org.opencontainers.image.version yang dibaca server sebagai versi Traefik.
    """
    cfg, img = old.get("Config") or {}, old_image.get("Config") or {}
    img_labels, img_env = img.get("Labels") or {}, set(img.get("Env") or [])
    host = old.get("HostConfig") or {}
    mode = host.get("NetworkMode") or ""
    nets = (old.get("NetworkSettings") or {}).get("Networks") or {}
    shared = mode in ("host", "none") or mode.startswith("container:")
    first = None if shared or not nets else next(iter(nets))
    return {
        "image": image,
        "name": NAME,
        "command": None if cfg.get("Cmd") == img.get("Cmd") else cfg.get("Cmd"),
        "entrypoint": None if cfg.get("Entrypoint") == img.get("Entrypoint") else cfg.get("Entrypoint"),
        "environment": [e for e in cfg.get("Env") or [] if e not in img_env],
        "labels": {k: v for k, v in (cfg.get("Labels") or {}).items() if img_labels.get(k) != v},
        "ports": [p for p in cfg.get("ExposedPorts") or {} if p not in (img.get("ExposedPorts") or {})] or None,
        "user": cfg.get("User") or None,
        "working_dir": None if cfg.get("WorkingDir") == img.get("WorkingDir") else cfg.get("WorkingDir") or None,
        "host_config": host,
        "networking_config": {"EndpointsConfig": {first: {"Aliases": nets[first].get("Aliases")}}} if first else None,
        "_more_networks": {} if shared else {n: ep.get("Aliases") for n, ep in nets.items() if n != first},
    }


class TraefikUpdater:
    def __init__(self, docker_client, ports: tuple[int, ...] = (), clock=time.monotonic, sleep=time.sleep,
                 port_open=_port_open):
        self.api = docker_client.api
        self.ports = ports
        self.clock, self.sleep, self.port_open = clock, sleep, port_open

    def current(self) -> str:
        c = _find(self.api, NAME)
        return (c or {}).get("Config", {}).get("Image", "")

    def recover(self) -> None:
        """Agent mati di tengah update: selesaikan, atau kembalikan container lama."""
        old = _find(self.api, OLD)
        if old is None:
            return
        new = _find(self.api, NAME)
        if new is not None and new["State"].get("Running"):
            log.info("update Traefik sebelumnya selesai, container lama dihapus")
            self.api.remove_container(OLD, force=True)
            return
        log.warning("update Traefik sebelumnya terputus, container lama dipasang lagi")
        self._restore(new is not None)

    def _restore(self, remove_new: bool) -> None:
        if remove_new:
            self.api.remove_container(NAME, force=True)
        self.api.rename(OLD, NAME)
        self.api.start(NAME)

    def _healthy(self, cid: str, host_mode: bool) -> str:
        """'' bila container tetap jalan dan port terbuka selama STEADY detik, selain itu alasannya."""
        start, since = self.clock(), None
        while self.clock() - start < WAIT:
            st = self.api.inspect_container(cid)["State"]
            if not st.get("Running") or st.get("Restarting"):
                return f"container berhenti (status {st.get('Status', '?')}, exit {st.get('ExitCode', '?')})"
            ready = not host_mode or all(self.port_open(p) for p in self.ports)
            since = (since or self.clock()) if ready else None
            if since is not None and self.clock() - since >= STEADY:
                return ""
            self.sleep(1)
        closed = [str(p) for p in self.ports if not self.port_open(p)]
        return f"port {', '.join(closed)} tidak menjawab setelah {WAIT} detik" if closed else "belum stabil"

    def _logs(self, cid: str) -> str:
        try:
            out = self.api.logs(cid, tail=5).decode("utf-8", "replace").strip()
        except Exception:
            return ""
        return f" Log terakhir: {out[-400:]}" if out else ""

    def update(self, image: str) -> str:
        """Pasang image (mis. traefik:v3.8.2). Kembali ke versi lama dan melempar UpdateError bila gagal."""
        m = IMAGE.fullmatch(image)
        if not m:
            raise UpdateError(f"image {image!r} ditolak, hanya traefik:vX.Y.Z")
        self.recover()
        old = _find(self.api, NAME)
        if old is None:
            raise UpdateError(f"container {NAME} tidak ada. Pasang node lewat installer dulu")
        if old["Config"].get("Image") == image:
            return "sudah versi ini"
        log.info("update Traefik: %s -> %s, menarik image", old["Config"].get("Image"), image)
        try:
            self.api.pull("traefik", tag=m[1])
        except Exception as e:
            raise UpdateError(f"image {image} tidak bisa ditarik: {e}"[:300]) from None
        args = clone_args(old, self.api.inspect_image(old["Image"]), image)
        more = args.pop("_more_networks")
        host_mode = (old.get("HostConfig") or {}).get("NetworkMode") == "host"

        # Mulai dari sini Traefik mati sebentar: port 80/443 harus lepas dulu sebelum container baru jalan
        self.api.rename(old["Id"], OLD)
        self.api.stop(OLD, timeout=10)
        cid = ""
        try:
            cid = self.api.create_container(**args)["Id"]
            for net, aliases in more.items():
                self.api.connect_container_to_network(cid, net, aliases=aliases)
            self.api.start(cid)
            problem = self._healthy(cid, host_mode)
        except Exception as e:
            problem = f"container baru gagal dibuat: {e}"[:300]
        if problem:
            problem += self._logs(cid) if cid else ""
            log.error("update Traefik gagal, kembali ke %s: %s", old["Config"].get("Image"), problem)
            self._restore(remove_new=bool(cid) or _find(self.api, NAME) is not None)
            raise UpdateError(problem)
        self.api.remove_container(OLD, force=True)
        log.info("Traefik sekarang %s", image)
        return "berhasil"
