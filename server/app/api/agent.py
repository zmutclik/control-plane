"""API untuk agent: daftar otomatis, lapor inventaris, ambil config."""
import asyncio

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import SessionLocal, get_db
from ..inventory import apply_report, audit, node_config
from ..models import Node
from ..schemas import ConfigOut, RegisterIn, RegisterOut, ReportIn, ReportOut
from ..security import hash_token, new_token, require_enroll_token, require_node
from ..traefik import config_hash
from ..traefik_version import agent_order
from ..tunnel import agent_tunnel

router = APIRouter(prefix="/api/agent", tags=["agent"])


@router.post("/register", response_model=RegisterOut, dependencies=[Depends(require_enroll_token)])
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    """Agent mendaftar sendiri pakai enroll token, mendapat token node unik."""
    token = new_token()
    node = db.scalar(select(Node).where(Node.name == body.name))
    if node is not None:
        # Siapa pun yang punya enroll token bisa memakai nama ini (agent yang kehilangan token, atau penyusup),
        # jadi token lama tetap berlaku sampai admin menyetujui penggantinya.
        node.claim_token_hash = hash_token(token)
        node.claim_from = request.client.host[:64] if request.client else ""
        audit(db, f"agent:{body.name}", "node.reregister", f"dari {node.claim_from or '-'}, menunggu persetujuan")
        db.commit()
        return RegisterOut(node_id=node.id, token=token, status="pending")
    # Node yang dinonaktifkan masih memegang enroll token, jadi bisa mendaftar lagi dengan nama lain
    blocked = db.scalar(select(Node.id).where(Node.status == "disabled").limit(1)) is not None
    status = "approved" if get_settings().auto_approve and not blocked else "pending"
    node = Node(name=body.name, token_hash=hash_token(token), status=status)
    db.add(node)
    audit(db, f"agent:{body.name}", "node.register", f"status={status}")
    db.commit()
    return RegisterOut(node_id=node.id, token=token, status=node.status)


@router.post("/report", response_model=ReportOut)
def report(body: ReportIn, node: Node = Depends(require_node), db: Session = Depends(get_db)):
    """Laporan berkala: info host + seluruh container. Mengembalikan hash config terbaru."""
    apply_report(db, node, body.model_dump())
    db.commit()
    ok = node.status == "approved"
    return ReportOut(status=node.status, config_hash=node.config_hash if ok else "",
                     traefik=agent_order(node) if ok else {}, tunnel=agent_tunnel(node) if ok else None)


@router.get("/config", response_model=ConfigOut)
def get_config(node: Node = Depends(require_node), db: Session = Depends(get_db)):
    """Dynamic config Traefik untuk node ini (ditulis agent ke file provider Traefik)."""
    if node.status != "approved":
        return ConfigOut(hash="", config={})
    cfg = node_config(db, node)
    db.commit()  # lepaskan koneksi, lihat get_db
    return ConfigOut(hash=config_hash(cfg), config=cfg)


def _current_hash(node_id: int) -> str:
    with SessionLocal() as db:
        node = db.get(Node, node_id)
        return node.config_hash if node and node.status == "approved" else ""


@router.get("/wait")
async def wait_for_change(hash: str = "", timeout: int = 25, node: Node = Depends(require_node)):
    """Long-poll: kembali segera setelah config node berubah dari `hash` (atau setelah timeout).

    Membuat edit di server sampai ke agent dalam ~1 detik tanpa polling cepat.
    """
    node_id = node.id
    for _ in range(max(1, min(timeout, 55))):
        current = await run_in_threadpool(_current_hash, node_id)
        if current != hash:
            return {"changed": True, "hash": current}
        await asyncio.sleep(1)
    return {"changed": False, "hash": hash}
