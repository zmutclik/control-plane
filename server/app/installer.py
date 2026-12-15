"""Installer node satu perintah: `curl -fsSL <server>/install.sh | sudo sh`.

Repo ini privat, jadi VM baru mengambil skrip dan source agent langsung dari server ini.
"""
import io
import re
import tarfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response

from .security import require_enroll_token
from .traefik_version import compose_tag, target

router = APIRouter(include_in_schema=False)

# Susunannya sama di repo dan di image: <root>/server/app, <root>/agent, <root>/deploy/node
ROOT = Path(__file__).resolve().parents[2]
COMPOSE = "deploy/node/docker-compose.yml"
BUNDLE = ("agent/Dockerfile", "agent/requirements.txt", "agent/cp_agent", COMPOSE)


def public_url(request: Request) -> str:
    """Alamat server seperti yang dipakai pengunjung, termasuk https di belakang reverse proxy."""
    https = "https" in (request.url.scheme, request.headers.get("x-forwarded-proto"))
    return f"{'https' if https else 'http'}://{request.url.netloc}"


@router.get("/install.sh")
def install_script(request: Request):
    """Tanpa login dan tanpa rahasia: token diminta saat skrip dijalankan."""
    url = public_url(request)
    # Header Host disisipkan ke skrip yang berjalan sebagai root, jadi tolak karakter di luar alamat biasa
    if not re.fullmatch(r"https?://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(:[0-9]+)?", url):
        raise HTTPException(400, "alamat server tidak valid")
    script = Path(__file__).with_name("install.sh").read_text().replace("__SERVER_URL__", url)
    return PlainTextResponse(script, headers={"Cache-Control": "no-store"})


def _clean(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    if "__pycache__" in info.name:
        return None
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    return info


@router.get("/install/node.tar.gz", dependencies=[Depends(require_enroll_token)])
def node_bundle():
    """Source agent + compose node, versinya selalu sama dengan server."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in BUNDLE:
            if name == COMPOSE:  # tag Traefik mengikuti target yang dipilih admin
                data = compose_tag((ROOT / name).read_text(), target()).encode()
                info = _clean(tar.gettarinfo(ROOT / name, arcname=name))
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.add(ROOT / name, arcname=name, filter=_clean)
    return Response(buf.getvalue(), media_type="application/gzip", headers={"Cache-Control": "no-store"})
