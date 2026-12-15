"""Cloudflare Tunnel per node.

  Server   --API-->  tunnel cp-<node>-xxxxxx (dikelola dari Cloudflare, bukan file config di VM)
  Agent    --docker-> container cp-cloudflared dengan token tunnel, di jaringan host
  Route    "Publik lewat tunnel": ingress hostname -> http://127.0.0.1:<port cp-tunnel> (Traefik), dan
           CNAME hostname -> <tunnel-id>.cfargotunnel.com (proxied) lewat sync DNS biasa

Token API yang sama dengan DNS, ditambah izin Account > Cloudflare Tunnel: Edit.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import time
from typing import TYPE_CHECKING

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .certs import decrypt_key, encrypt_key
from .config import Settings, get_settings
from .models import Node

if TYPE_CHECKING:
    from .dns.base import DesiredRecord
    from .dns.sync import SyncResult

log = logging.getLogger(__name__)

API = "https://api.cloudflare.com/client/v4"


class TunnelError(RuntimeError):
    pass


class TunnelApi:
    def __init__(self, token: str, account_id: str = "", client: httpx.Client | None = None):
        self.http = client or httpx.Client(base_url=API, timeout=20)
        self.http.headers["Authorization"] = f"Bearer {token}"
        self._account = account_id

    @classmethod
    def from_settings(cls, s: Settings, timeout: float = 20) -> TunnelApi:
        if not s.cloudflare_dns_on:
            raise TunnelError("DNS Cloudflare belum aktif. Isi CP_CLOUDFLARE_API_TOKEN di .env server.")
        return cls(s.cloudflare_api_token, s.cloudflare_account_id, httpx.Client(base_url=API, timeout=timeout))

    def _req(self, method: str, url: str, **kw) -> dict:
        try:
            r = self.http.request(method, url, **kw)
        except httpx.HTTPError as e:
            raise TunnelError(f"Cloudflare tidak bisa dihubungi: {e}") from None
        try:
            data = r.json()
        except ValueError:
            raise TunnelError(f"{method} {url}: HTTP {r.status_code}") from None
        if not data.get("success", False):
            errors = data.get("errors") or []
            msg = "; ".join(str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in errors)
            if r.status_code == 403 or any(isinstance(e, dict) and e.get("code") in (9109, 10000) for e in errors):
                msg += ". Token perlu izin Account > Cloudflare Tunnel: Edit"
            raise TunnelError(msg or f"HTTP {r.status_code}")
        return data

    @property
    def account(self) -> str:
        """Akun dari CP_CLOUDFLARE_ACCOUNT_ID, atau satu-satunya akun yang bisa dibuka token."""
        if not self._account:
            accounts = self._req("GET", "/accounts", params={"per_page": 50})["result"]
            if len(accounts) != 1:
                raise TunnelError("Token bisa membuka " + (f"{len(accounts)} akun" if accounts else "tidak satu akun pun")
                                  + ". Isi CP_CLOUDFLARE_ACCOUNT_ID di .env server.")
            self._account = accounts[0]["id"]
        return self._account

    def _url(self, tunnel_id: str = "", tail: str = "") -> str:
        return f"/accounts/{self.account}/cfd_tunnel" + (f"/{tunnel_id}" if tunnel_id else "") + tail

    def create(self, name: str) -> str:
        data = self._req("POST", self._url(), json={"name": name, "config_src": "cloudflare"})
        return data["result"]["id"]

    def token(self, tunnel_id: str) -> str:
        return str(self._req("GET", self._url(tunnel_id, "/token"))["result"])

    def put_ingress(self, tunnel_id: str, ingress: list[dict]) -> None:
        self._req("PUT", self._url(tunnel_id, "/configurations"), json={"config": {"ingress": ingress}})

    def get(self, tunnel_id: str) -> dict:
        return self._req("GET", self._url(tunnel_id))["result"]

    def delete(self, tunnel_id: str) -> None:
        """Putuskan koneksi cloudflared yang masih ada, lalu hapus tunnel. Tunnel yang sudah tidak ada dianggap beres."""
        try:
            self._req("DELETE", self._url(tunnel_id, "/connections"))
            self._req("DELETE", self._url(tunnel_id))
        except TunnelError as e:
            if "not found" in str(e).lower() or "does not exist" in str(e).lower():
                return
            raise

    def close(self) -> None:
        self.http.close()


# Bisa diganti di tes
api_factory = TunnelApi.from_settings


def ingress_for(node: Node, hosts: list[str]) -> list[dict]:
    service = f"http://127.0.0.1:{node.tunnel_port}"
    return [{"hostname": h, "service": service} for h in sorted(hosts)] + [{"service": "http_status:404"}]


def _hash(ingress: list[dict]) -> str:
    return hashlib.sha256(json.dumps(ingress, sort_keys=True).encode()).hexdigest()


def agent_tunnel(node: Node) -> dict[str, str]:
    """Bagian tunnel di jawaban laporan agent. Token kosong: agent menghapus cp-cloudflared."""
    token = decrypt_key(node.tunnel_token) if node.tunnel_enabled and node.tunnel_token else ""
    return {"token": token}


def tunnel_name(node: Node) -> str:
    label = re.sub(r"[^a-z0-9-]+", "-", node.name.lower()).strip("-")[:40] or "node"
    return f"cp-{label}-{secrets.token_hex(3)}"


def enable(db: Session, node: Node, actor: str) -> None:
    """Buat tunnel untuk node (bila belum ada) dan kirim tokennya ke agent. Melempar TunnelError."""
    from .dns.sync import _sync_lock, request_dns_sync
    from .inventory import audit, refresh_node_config

    if node.status != "approved":
        raise TunnelError("Node belum disetujui.")
    if not node.tunnel_supported or not node.tunnel_port:
        raise TunnelError("Traefik atau agent di node ini belum mendukung tunnel. Jalankan ulang perintah pemasangan di VM ini.")
    with _sync_lock:  # jangan bersamaan dengan sync yang sedang menghapus tunnel lama node ini
        api = api_factory(get_settings())
        try:
            if not node.tunnel_id:
                name = tunnel_name(node)
                node.tunnel_id, node.tunnel_name = api.create(name), name
                audit(db, actor, "tunnel.create", f"{node.name}: {name}")
                db.commit()  # tunnel sudah ada di Cloudflare: jangan sampai lupa id-nya bila langkah berikutnya gagal
            node.tunnel_token = encrypt_key(api.token(node.tunnel_id))
        finally:
            api.close()
        node.tunnel_enabled, node.tunnel_config_hash, node.tunnel_error = True, "", ""
        audit(db, actor, "tunnel.enable", node.name)
        refresh_node_config(db, node, actor)
        db.commit()
    _status_cache.pop(node.tunnel_id, None)
    request_dns_sync()


def disable(db: Session, node: Node, actor: str) -> None:
    """Matikan tunnel node: agent menghapus cloudflared, tunnel dihapus di Cloudflare (dicoba lagi saat sync bila gagal)."""
    from .dns.sync import _sync_lock, request_dns_sync
    from .inventory import audit, refresh_node_config

    with _sync_lock:
        node.tunnel_enabled, node.tunnel_token, node.tunnel_config_hash = False, "", ""
        audit(db, actor, "tunnel.disable", node.name)
        refresh_node_config(db, node, actor)
        db.commit()
        _remove_remote(db, node, get_settings())
        db.commit()
    request_dns_sync()


def forget_node(db: Session, node: Node, actor: str) -> None:
    """Node dihapus: hapus juga tunnel-nya di Cloudflare. Gagal tidak menghalangi penghapusan node."""
    from .inventory import audit

    if not node.tunnel_id:
        return
    try:
        api = api_factory(get_settings())
        try:
            api.delete(node.tunnel_id)
        finally:
            api.close()
        audit(db, actor, "tunnel.delete", f"{node.name}: {node.tunnel_name}")
    except TunnelError as e:
        audit(db, actor, "tunnel.delete", f"{node.name}: tunnel {node.tunnel_name} tidak terhapus di Cloudflare ({e}). "
                                          "Hapus manual di Zero Trust > Networks > Tunnels.")


def _remove_remote(db: Session, node: Node, s: Settings) -> bool:
    from .inventory import audit

    try:
        api = api_factory(s)
        try:
            api.delete(node.tunnel_id)
        finally:
            api.close()
    except TunnelError as e:
        node.tunnel_error = f"Tunnel belum terhapus di Cloudflare: {e}"[:500]
        return False
    audit(db, "dns-sync", "tunnel.delete", f"{node.name}: {node.tunnel_name}")
    _status_cache.pop(node.tunnel_id, None)
    node.tunnel_id = node.tunnel_name = node.tunnel_error = ""
    return True


def sync_tunnels(db: Session, s: Settings, desired_cf: dict[tuple[str, str], DesiredRecord], res: SyncResult) -> None:
    """Samakan ingress tiap tunnel dengan CNAME yang diinginkan, dan hapus tunnel yang sudah dimatikan.

    Dipanggil sync DNS sebelum record dibuat, supaya hostname sudah dikenal tunnel saat DNS-nya muncul.
    """
    nodes = [n for n in db.scalars(select(Node).where(Node.tunnel_id != "").order_by(Node.id))]
    if not nodes:
        return

    def act(msg: str) -> str:
        res.actions.append(f"[cloudflare] {'(simulasi) ' if s.dns_dry_run else ''}{msg}")
        return res.actions[-1]

    for node in nodes:
        if not node.tunnel_enabled:
            line = act(f"hapus tunnel {node.tunnel_name} milik {node.name}")
            if not s.dns_dry_run:
                if _remove_remote(db, node, s):
                    res.applied.add(line)
                else:
                    res.errors.append(f"[cloudflare] {node.tunnel_error}")
            continue
        if not node.tunnel_on or node.status != "approved":
            continue
        hosts = [d.name for d in desired_cf.values() if d.type == "CNAME" and d.content == node.tunnel_target]
        ingress = ingress_for(node, hosts)
        h = _hash(ingress)
        if h == node.tunnel_config_hash:
            continue
        line = act(f"tunnel {node.name}: {', '.join(sorted(hosts)) or 'tanpa hostname'}")
        if s.dns_dry_run:
            continue
        try:
            api = api_factory(s)
            try:
                api.put_ingress(node.tunnel_id, ingress)
            finally:
                api.close()
        except TunnelError as e:
            node.tunnel_error = f"Ingress tunnel gagal dikirim: {e}"[:500]
            res.errors.append(f"[cloudflare] tunnel {node.name}: {e}")
            continue
        node.tunnel_config_hash, node.tunnel_error = h, ""
        res.applied.add(line)


# tunnel_id -> (kapan, status). Status dibaca dari Cloudflare paling sering tiap 30 detik
_status_cache: dict[str, tuple[float, str]] = {}


def remote_status(node: Node) -> str:
    """healthy | degraded | down | inactive menurut Cloudflare, atau "error: ..." bila tidak bisa dibaca."""
    if not node.tunnel_id:
        return ""
    at, status = _status_cache.get(node.tunnel_id, (0.0, ""))
    if time.monotonic() - at < 30:
        return status
    try:
        api = api_factory(get_settings(), timeout=5)  # dibaca saat halaman node dibuka
        try:
            status = str(api.get(node.tunnel_id).get("status") or "")
        finally:
            api.close()
    except TunnelError as e:
        status = f"error: {e}"[:300]
    _status_cache[node.tunnel_id] = (time.monotonic(), status)
    return status
