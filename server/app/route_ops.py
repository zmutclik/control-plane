"""Operasi route yang dipakai bersama oleh Admin API dan Web UI."""
from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .config import get_settings
from .dns.sync import request_dns_sync
from .inventory import audit, refresh_node_config
from .labels import host_rule
from .models import Node, Route
from .schemas import RouteCreate, RoutePatch

_FIELDS = (
    "entrypoints", "middlewares", "priority", "tls", "cert_resolver", "target_url",
    "container_name", "container_port", "scheme", "pass_host_header", "skip_tls_verify",
    "dns_internal", "dns_public", "dns_private", "private_restrict", "dns_proxied", "enabled",
)


def _apply(route: Route, data: RouteCreate | RoutePatch) -> None:
    sent = data.model_fields_set
    if route.source == "node":
        pass  # hostname route DNS node mengikuti nama node dan CP_NODE_DNS_DOMAIN
    elif data.hostnames:
        route.rule = host_rule(data.hostnames)
    elif data.rule:
        route.rule = data.rule
    for f in _FIELDS:
        if f in sent:
            v = getattr(data, f)
            if v is None and f not in ("priority", "dns_proxied", "container_port"):
                continue
            setattr(route, f, v)
    # satu hostname hanya punya satu tujuan di Cloudflare
    if data.dns_private:
        route.dns_public = False
    elif data.dns_public:
        route.dns_private = False
    # target_url dan container saling eksklusif: yang terakhir dikirim yang dipakai
    if "target_url" in sent and route.target_url and "container_name" not in sent:
        route.container_name = ""
    elif "container_name" in sent and route.container_name and "target_url" not in sent:
        route.target_url = ""


def create_route(db: Session, data: RouteCreate, actor: str) -> Route:
    node = db.get(Node, data.node_id)
    if node is None:
        raise HTTPException(404, "node tidak ditemukan")
    if any(r.name == data.name for r in node.routes):
        raise HTTPException(409, f"route '{data.name}' sudah ada di node {node.name}")
    s = get_settings()
    route = Route(
        node=node, name=data.name, source="manual",
        entrypoints=[e.strip() for e in s.default_entrypoints.split(",") if e.strip()],
        cert_resolver=s.default_cert_resolver, middlewares=[],
    )
    _apply(route, data)
    db.add(route)
    db.flush()
    audit(db, actor, "route.create", f"{node.name}/{route.name} rule={route.rule}")
    refresh_node_config(db, node, actor)
    db.commit()
    request_dns_sync()
    return route


def patch_route(db: Session, route: Route, data: RoutePatch, actor: str) -> Route:
    _apply(route, data)
    if route.source == "label":
        route.overridden = True  # diedit di server -> label tidak menimpa lagi
    audit(db, actor, "route.update", f"{route.node.name}/{route.name} {data.model_dump(exclude_unset=True)}")
    db.flush()
    refresh_node_config(db, route.node, actor)
    db.commit()
    request_dns_sync()  # perubahan DNS saja tidak mengubah config Traefik
    return route


def delete_route(db: Session, route: Route, actor: str) -> str:
    node = route.node
    if route.source == "node":
        raise HTTPException(400, "route DNS node tidak bisa dihapus. Nonaktifkan saja, atau kosongkan CP_NODE_DNS_DOMAIN")
    if route.source == "label":
        # route dari label akan muncul lagi saat agent lapor, jadi cukup dinonaktifkan
        route.enabled, route.overridden = False, True
        result = "disabled"
    else:
        node.routes.remove(route)
        result = "deleted"
    audit(db, actor, f"route.{result}", f"{node.name}/{route.name}")
    db.flush()
    refresh_node_config(db, node, actor)
    db.commit()
    return result


def reset_route(db: Session, route: Route, actor: str) -> None:
    """Kembalikan route label ke nilai dari label (berlaku saat laporan agent berikutnya)."""
    if route.source != "label":
        raise HTTPException(400, "hanya route dari label yang bisa di-reset")
    route.overridden = False
    route.skip_tls_verify = False  # tidak ada labelnya, jadi laporan agent tidak mengembalikannya
    route.enabled = True
    audit(db, actor, "route.reset", f"{route.node.name}/{route.name}")
    db.commit()
