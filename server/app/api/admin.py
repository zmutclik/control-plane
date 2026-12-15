"""Admin API (HTTP Basic atau sesi login UI). Dokumentasi interaktif: /docs"""
from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from ..auth import require_admin, require_login
from ..cert_ops import delete_certificate, save_certificate
from ..certs import CertError
from ..db import get_db
from ..config import get_settings
from ..dns.sync import SyncBusy, hostname_conflicts, move_hostname, sync_now
from ..inventory import audit, node_config, refresh_all_nodes, refresh_node_config, resolve_claim
from ..models import AccessList, AuditLog, Certificate, Container, DnsRecord, Middleware, Node, Route
from ..route_ops import create_route, delete_route, patch_route, reset_route
from ..schemas import (
    AccessListOut, CertificateIn, CertificateOut, ClaimIn, ContainerOut, DnsRecordOut, HostnameConflictOut, HostnameMoveIn,
    MiddlewareIn, MiddlewareOut, NodeOut, NodePatch, RouteCreate, RouteOut, RoutePatch, SyncOut,
)
from ..traefik import redact_config
from ..tunnel import forget_node

router = APIRouter(prefix="/api", tags=["admin"])


def _rows(db: Session, query: Select) -> list:
    rows = list(db.scalars(query))
    db.commit()  # lepaskan koneksi, lihat get_db
    return rows


def _node(db: Session, node_id: int) -> Node:
    node = db.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "node tidak ditemukan")
    return node


def _route(db: Session, route_id: int) -> Route:
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404, "route tidak ditemukan")
    return r


# ---------- nodes ----------
@router.get("/nodes", response_model=list[NodeOut])
def list_nodes(db: Session = Depends(get_db), _: str = Depends(require_login)):
    return _rows(db, select(Node).order_by(Node.name))


@router.patch("/nodes/{node_id}", response_model=NodeOut)
def update_node(node_id: int, body: NodePatch, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    node = _node(db, node_id)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(node, k, v if k == "status" else (v or ""))
    audit(db, user, "node.update", f"{node.name} {body.model_dump(exclude_unset=True)}")
    refresh_node_config(db, node, user)
    db.commit()
    return node


@router.post("/nodes/{node_id}/claim", response_model=NodeOut)
def decide_claim(node_id: int, body: ClaimIn, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    """Setujui atau tolak agent yang mendaftar dengan nama node yang sudah ada."""
    node = _node(db, node_id)
    if not resolve_claim(db, node, body.claim, body.approve, user):
        raise HTTPException(409, "permintaan itu sudah tidak ada atau sudah berganti")
    return node


@router.delete("/nodes/{node_id}")
def delete_node(node_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    node = _node(db, node_id)
    audit(db, user, "node.delete", node.name)
    forget_node(db, node, user)
    db.delete(node)
    db.commit()
    from ..dns.sync import request_dns_sync
    request_dns_sync()
    return {"deleted": node.name}


@router.get("/nodes/{node_id}/config")
def preview_config(node_id: int, db: Session = Depends(get_db), _: str = Depends(require_login)):
    return redact_config(node_config(db, _node(db, node_id)))


@router.get("/containers", response_model=list[ContainerOut])
def list_containers(node_id: int | None = None, db: Session = Depends(get_db), _: str = Depends(require_login)):
    q = select(Container).order_by(Container.node_id, Container.name)
    if node_id is not None:
        q = q.where(Container.node_id == node_id)
    return _rows(db, q)


# ---------- routes ----------
@router.get("/routes", response_model=list[RouteOut])
def list_routes(node_id: int | None = None, db: Session = Depends(get_db), _: str = Depends(require_login)):
    q = select(Route).order_by(Route.node_id, Route.name)
    if node_id is not None:
        q = q.where(Route.node_id == node_id)
    return _rows(db, q)


@router.post("/routes", response_model=RouteOut, status_code=201)
def add_route(body: RouteCreate, db: Session = Depends(get_db), user: str = Depends(require_login)):
    return create_route(db, body, user)


@router.patch("/routes/{route_id}", response_model=RouteOut)
def edit_route(route_id: int, body: RoutePatch, db: Session = Depends(get_db), user: str = Depends(require_login)):
    return patch_route(db, _route(db, route_id), body, user)


@router.delete("/routes/{route_id}")
def remove_route(route_id: int, db: Session = Depends(get_db), user: str = Depends(require_login)):
    return {"result": delete_route(db, _route(db, route_id), user)}


@router.post("/routes/{route_id}/reset")
def reset_label_route(route_id: int, db: Session = Depends(get_db), user: str = Depends(require_login)):
    reset_route(db, _route(db, route_id), user)
    return {"result": "reset"}


# ---------- daftar akses (dikelola lewat Web UI, menu Akses) ----------
@router.get("/access-lists", response_model=list[AccessListOut])
def list_access_lists(db: Session = Depends(get_db), _: str = Depends(require_login)):
    return _rows(db, select(AccessList).order_by(AccessList.name))


# ---------- middlewares (global) ----------
@router.get("/middlewares", response_model=list[MiddlewareOut])
def list_middlewares(db: Session = Depends(get_db), _: str = Depends(require_login)):
    return _rows(db, select(Middleware).order_by(Middleware.name))


@router.put("/middlewares/{name}", response_model=MiddlewareOut)
def put_middleware(name: str, body: MiddlewareIn, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    m = db.scalar(select(Middleware).where(Middleware.name == name))
    if m is None:
        m = Middleware(name=name)
        db.add(m)
    m.config = body.config
    audit(db, user, "middleware.put", name)
    db.flush()
    refresh_all_nodes(db, user)
    db.commit()
    return m


@router.delete("/middlewares/{name}")
def delete_middleware(name: str, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    m = db.scalar(select(Middleware).where(Middleware.name == name))
    if m is None:
        raise HTTPException(404, "middleware tidak ditemukan")
    db.delete(m)
    audit(db, user, "middleware.delete", name)
    db.flush()
    refresh_all_nodes(db, user)
    db.commit()
    return {"deleted": name}


# ---------- sertifikat milik sendiri ----------
@router.get("/certificates", response_model=list[CertificateOut])
def list_certificates(db: Session = Depends(get_db), _: str = Depends(require_login)):
    return _rows(db, select(Certificate).order_by(Certificate.name))


@router.put("/certificates/{name}", response_model=CertificateOut)
def put_certificate(
    body: CertificateIn, name: str = Path(pattern=r"^[A-Za-z0-9._-]{1,100}$"),
    db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    row = db.scalar(select(Certificate).where(Certificate.name == name)) or Certificate(name=name)
    try:
        return save_certificate(db, row, user, cert=body.cert.encode(), key=body.key.encode(),
                                chain=body.chain.encode(), node_ids=body.nodes)
    except CertError as e:
        db.rollback()
        raise HTTPException(422, str(e)) from None


@router.delete("/certificates/{name}")
def remove_certificate(name: str, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    row = db.scalar(select(Certificate).where(Certificate.name == name))
    if row is None:
        raise HTTPException(404, "sertifikat tidak ditemukan")
    delete_certificate(db, row, user)
    return {"deleted": name}


# ---------- DNS ----------
@router.get("/dns/records", response_model=list[DnsRecordOut])
def list_dns(db: Session = Depends(get_db), _: str = Depends(require_login)):
    return _rows(db, select(DnsRecord).order_by(DnsRecord.provider, DnsRecord.name))


@router.get("/dns/conflicts", response_model=list[HostnameConflictOut])
def list_dns_conflicts(db: Session = Depends(get_db), _: str = Depends(require_login)):
    """Node yang meminta hostname milik node lain."""
    conflicts = hostname_conflicts(db, get_settings())
    db.commit()  # lepaskan koneksi, lihat get_db
    return conflicts


@router.post("/dns/move")
def move_dns(body: HostnameMoveIn, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    if not move_hostname(db, get_settings(), body.provider, body.name, body.node_id, user):
        raise HTTPException(409, "node itu tidak sedang meminta hostname ini")
    return {"moved": body.name}


@router.post("/dns/sync", response_model=SyncOut)
def sync_dns_now(db: Session = Depends(get_db), _: str = Depends(require_login)):
    try:
        res = sync_now(db)
    except SyncBusy as e:
        raise HTTPException(409, str(e)) from None
    return SyncOut(dry_run=res.dry_run, actions=res.actions, errors=res.errors)


@router.get("/audit")
def list_audit(limit: int = 100, db: Session = Depends(get_db), _: str = Depends(require_login)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 1000)))
    return [{"at": r.at, "actor": r.actor, "action": r.action, "detail": r.detail} for r in rows]
