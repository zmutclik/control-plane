"""Cloudflare Tunnel di VM ini: container cp-cloudflared dengan token dari server.

cloudflared memakai jaringan host dan meneruskan pengunjung ke entrypoint cp-tunnel Traefik di 127.0.0.1.
Hanya container berlabel control-plane.tunnel yang diubah atau dihapus, jadi cloudflared buatan sendiri aman.
Token dikirim lewat environment (bukan argumen), dan yang disimpan di label hanya hash-nya untuk mendeteksi pergantian.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re

from .traefik_update import NAME as TRAEFIK
from .traefik_update import _find

log = logging.getLogger("cp-agent")
NAME = "cp-cloudflared"
LABEL = "control-plane.tunnel"
_ENTRYPOINT = re.compile(r"--entrypoints\.cp-tunnel\.address=(?:[^\s:]*|\[[^\]]*\]):(\d+)$", re.IGNORECASE)


class TunnelError(RuntimeError):
    pass


def tunnel_port(api) -> int:
    """Port entrypoint cp-tunnel di container Traefik dari installer. 0 bila belum ada (compose lama)."""
    try:
        c = _find(api, TRAEFIK)
    except Exception:
        return 0
    for arg in ((c or {}).get("Config") or {}).get("Cmd") or []:
        if m := _ENTRYPOINT.match(str(arg)):
            port = int(m[1])
            return port if 0 < port < 65536 else 0
    return 0


class TunnelRunner:
    def __init__(self, docker_client, image: str | None = None):
        self.api = docker_client.api
        self.image = image or os.environ.get("CP_CLOUDFLARED_IMAGE") or "cloudflare/cloudflared:latest"

    def ensure(self, token: str) -> str:
        """Samakan container dengan permintaan server. Kembali: apa yang dilakukan, untuk log."""
        c = _find(self.api, NAME)
        ours = c is not None and LABEL in ((c.get("Config") or {}).get("Labels") or {})
        if not token:
            if ours:
                self.api.remove_container(NAME, force=True)
                return "dihapus"
            return ""
        want = hashlib.sha256(token.encode()).hexdigest()[:16]
        if c is not None and not ours:
            raise TunnelError(f"sudah ada container {NAME} yang bukan buatan control-plane. Hapus atau ganti namanya")
        if ours and c["Config"]["Labels"][LABEL] == want:
            st = c.get("State") or {}
            if st.get("Running") or st.get("Restarting"):
                return ""
            self.api.start(NAME)
            return "dijalankan lagi"
        if ours:
            self.api.remove_container(NAME, force=True)  # token berganti: buat ulang
        repo, _, tag = self.image.rpartition(":") if ":" in self.image.split("/")[-1] else (self.image, "", "latest")
        try:
            self.api.pull(repo, tag=tag)
        except Exception as e:  # registry tidak terjangkau: pakai image yang sudah ada bila ada
            log.warning("image %s tidak bisa ditarik: %s", self.image, e)
        try:
            cid = self.api.create_container(
                image=self.image, name=NAME, command=["tunnel", "--no-autoupdate", "run"],
                environment={"TUNNEL_TOKEN": token}, labels={LABEL: want},
                host_config=self.api.create_host_config(network_mode="host", restart_policy={"Name": "unless-stopped"}),
            )["Id"]
            self.api.start(cid)
        except Exception as e:
            raise TunnelError(f"{NAME} gagal dibuat: {e}"[:300]) from None
        return "dibuat"
