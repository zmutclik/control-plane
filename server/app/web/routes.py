"""Web UI sederhana (Jinja2, tanpa build frontend)."""
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..dns import sync as dns_sync
from ..inventory import audit, node_config, refresh_node_config
from ..labels import hosts_from_rule
from ..models import AuditLog, DnsRecord, Node, Route, utcnow
from ..route_ops import create_route, delete_route, patch_route, reset_route
from ..schemas import RouteCreate, RoutePatch
from ..security import require_admin

router = APIRouter(dependencies=[Depends(require_admin)], include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def _online(node: Node) -> bool:
    if node.last_seen is None:
        return False
    return utcnow() - node.last_seen < timedelta(seconds=get_settings().node_offline_after)


templates.env.globals.update(online=_online, hosts_from_rule=hosts_from_rule)


def _back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _csv(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


def _err(e: ValidationError) -> str:
    return "; ".join(str(x.get("msg")) for x in e.errors())


@router.get("/")
def dashboard(request: Request, db: Session = Depends(get_db)):
    nodes = list(db.scalars(select(Node).order_by(Node.name)))
    dns_count = db.scalar(select(func.count()).select_from(DnsRecord)) or 0
    return templates.TemplateResponse(request, "dashboard.html", {
        "nodes": nodes, "dns_count": dns_count, "dns_last": dns_sync.last_result, "s": get_settings(),
    })


@router.get("/ui/nodes/{node_id}")
def node_detail(request: Request, node_id: int, db: Session = Depends(get_db), error: str = ""):
    node = db.get(Node, node_id)
    if node is None:
        raise HTTPException(404)
    import yaml
    cfg = yaml.safe_dump(node_config(db, node), sort_keys=False, allow_unicode=True)
    return templates.TemplateResponse(request, "node.html", {"node": node, "cfg": cfg, "error": error})


@router.post("/ui/nodes/{node_id}")
def node_update(
    node_id: int, status: str = Form(...), internal_ip_override: str = Form(""),
    public_ip_override: str = Form(""), db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    node = db.get(Node, node_id)
    if node is None or status not in {"approved", "pending", "disabled"}:
        raise HTTPException(400)
    node.status = status
    node.internal_ip_override = internal_ip_override.strip()
    node.public_ip_override = public_ip_override.strip()
    audit(db, user, "node.update", f"{node.name} status={status}")
    refresh_node_config(db, node, user)
    db.commit()
    return _back(f"/ui/nodes/{node_id}")


@router.post("/ui/nodes/{node_id}/delete")
def node_delete(node_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    node = db.get(Node, node_id)
    if node:
        audit(db, user, "node.delete", node.name)
        db.delete(node)
        db.commit()
        dns_sync.request_dns_sync()
    return _back("/")


@router.post("/ui/nodes/{node_id}/expose")
def expose_container(
    node_id: int, container_name: str = Form(...), hostnames: str = Form(...), port: str = Form(""),
    dns_public: bool = Form(False), db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    """Buat route manual untuk container yang tidak punya label."""
    name = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in container_name)
    try:
        data = RouteCreate(
            node_id=node_id, name=name, container_name=container_name, hostnames=_csv(hostnames),
            container_port=int(port) if port.strip().isdigit() else None, dns_public=dns_public,
        )
        create_route(db, data, user)
    except ValidationError as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(_err(e))))
    except HTTPException as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(e.detail)))
    return _back(f"/ui/nodes/{node_id}")


@router.post("/ui/nodes/{node_id}/routes")
def add_manual_route(
    node_id: int, name: str = Form(...), hostnames: str = Form(...), target_url: str = Form(...),
    dns_public: bool = Form(False), db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    """Route ke layanan non-docker (mis. SIMRS di VM lain): target_url langsung."""
    try:
        create_route(db, RouteCreate(node_id=node_id, name=name.strip(), hostnames=_csv(hostnames),
                                     target_url=target_url.strip(), dns_public=dns_public), user)
    except ValidationError as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(_err(e))))
    except HTTPException as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(e.detail)))
    return _back(f"/ui/nodes/{node_id}")


@router.get("/ui/routes/{route_id}")
def route_edit(request: Request, route_id: int, db: Session = Depends(get_db), error: str = ""):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "route.html", {"r": r, "error": error})


@router.post("/ui/routes/{route_id}")
def route_save(
    route_id: int,
    rule: str = Form(...), target_url: str = Form(""), container_name: str = Form(""),
    container_port: str = Form(""), scheme: str = Form("http"), entrypoints: str = Form(""),
    middlewares: str = Form(""), cert_resolver: str = Form(""), priority: str = Form(""),
    tls: bool = Form(False), enabled: bool = Form(False), pass_host_header: bool = Form(False),
    dns_internal: bool = Form(False), dns_public: bool = Form(False), dns_proxied: str = Form(""),
    db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    try:
        data = RoutePatch(
            rule=rule.strip(), target_url=target_url.strip(), container_name=container_name.strip(),
            container_port=int(container_port) if container_port.strip().isdigit() else None,
            scheme=scheme, entrypoints=_csv(entrypoints), middlewares=_csv(middlewares),
            cert_resolver=cert_resolver.strip(), priority=int(priority) if priority.strip().lstrip("-").isdigit() else None,
            tls=tls, enabled=enabled, pass_host_header=pass_host_header,
            dns_internal=dns_internal, dns_public=dns_public,
            dns_proxied={"": None, "true": True, "false": False}.get(dns_proxied),
        )
    except ValidationError as e:
        return _back(f"/ui/routes/{route_id}?error=" + quote(str(_err(e))))
    patch_route(db, r, data, user)
    return _back(f"/ui/nodes/{r.node_id}")


@router.post("/ui/routes/{route_id}/delete")
def route_delete(route_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    node_id = r.node_id
    delete_route(db, r, user)
    return _back(f"/ui/nodes/{node_id}")


@router.post("/ui/routes/{route_id}/reset")
def route_reset(route_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    reset_route(db, r, user)
    return _back(f"/ui/nodes/{r.node_id}")


@router.get("/ui/dns")
def dns_page(request: Request, db: Session = Depends(get_db)):
    records = list(db.scalars(select(DnsRecord).order_by(DnsRecord.provider, DnsRecord.name)))
    return templates.TemplateResponse(request, "dns.html", {
        "records": records, "last": dns_sync.last_result, "s": get_settings(),
    })


@router.post("/ui/dns/sync")
def dns_sync_now(db: Session = Depends(get_db)):
    dns_sync.run_sync(db)
    return _back("/ui/dns")


@router.get("/ui/audit")
def audit_page(request: Request, db: Session = Depends(get_db)):
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200)))
    return templates.TemplateResponse(request, "audit.html", {"rows": rows})
