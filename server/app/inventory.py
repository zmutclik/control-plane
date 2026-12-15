"""Logika inti: menerima laporan agent dan menyusun ulang config node."""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .config import get_settings
from .dns.sync import request_dns_sync
from .labels import parse_labels
from .models import (
    AuditLog, Certificate, Container, Middleware, Node, Route, acme_order_nodes, certificate_nodes, utcnow,
)
from .traefik import build_config, config_hash

log = logging.getLogger(__name__)

# Field route yang berasal dari label (ditimpa saat sync, kecuali route di-override)
_LABEL_FIELDS = (
    "rule", "entrypoints", "middlewares", "priority", "tls", "cert_resolver",
    "container_port", "scheme", "pass_host_header", "dns_internal", "dns_public", "dns_private", "dns_tunnel", "private_restrict", "dns_proxied",
)


def audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    db.add(AuditLog(actor=actor, action=action, detail=detail[:4000]))


def node_config(db: Session, node: Node) -> dict[str, Any]:
    mws = list(db.scalars(select(Middleware).order_by(Middleware.name)))
    return build_config(node, list(node.routes), mws, list(db.scalars(select(Certificate))))


def refresh_node_config(db: Session, node: Node, actor: str = "system") -> bool:
    """Hitung ulang config node. Return True bila berubah."""
    new_hash = config_hash(node_config(db, node))
    if new_hash == node.config_hash:
        return False
    node.config_hash = new_hash
    audit(db, actor, "config.changed", f"node={node.name} hash={new_hash[:12]}")
    request_dns_sync()
    return True


def refresh_all_nodes(db: Session, actor: str = "system") -> None:
    for node in db.scalars(select(Node)):
        refresh_node_config(db, node, actor)


def resolve_claim(db: Session, node: Node, claim: str, approve: bool, actor: str) -> bool:
    """Setujui atau tolak agent yang mendaftar dengan nama node ini. False bila permintaannya sudah berganti."""
    if not claim or claim != node.claim:
        return False
    if approve:
        node.token_hash = node.claim_token_hash
        db.flush()
        # Private key sertifikat tidak ikut terkirim sampai admin mencentang node ini lagi
        db.execute(delete(acme_order_nodes).where(acme_order_nodes.c.node_id == node.id))
        if db.execute(delete(certificate_nodes).where(certificate_nodes.c.node_id == node.id)).rowcount:
            audit(db, actor, "certificate.revoked", f"sertifikat ditarik dari {node.name}")
        db.expire_all()
    audit(db, actor, "node.claim.approve" if approve else "node.claim.reject", f"{node.name} dari {node.claim_from or '-'}")
    node.claim_token_hash = node.claim_from = ""
    db.flush()
    refresh_node_config(db, node, actor)
    db.commit()
    return True


def apply_report(db: Session, node: Node, report: dict[str, Any]) -> None:
    s = get_settings()
    node.last_seen = utcnow()
    node.agent_version = report.get("agent_version", "")[:50]
    node.internal_ip = report.get("internal_ip") or node.internal_ip
    node.public_ip = report.get("public_ip") or node.public_ip
    node.docker_network = report.get("docker_network") or ""
    node.host_info = report.get("host") or {}
    if report.get("applied_hash") is not None:
        node.config_applied_hash = report["applied_hash"]

    # ---- containers: upsert + hapus yang hilang ----
    existing = {c.name: c for c in node.containers}
    seen: set[str] = set()
    for c in report.get("containers", []):
        name = c["name"].lstrip("/")
        seen.add(name)
        row = existing.get(name)
        if row is None:
            row = Container(node=node, name=name)
            db.add(row)
            existing[name] = row
        row.container_id = c.get("id", "")[:64]
        row.image = c.get("image", "")[:512]
        row.state = c.get("state", "")
        row.labels = c.get("labels") or {}
        row.ports = c.get("ports") or []
        row.networks = c.get("networks") or {}
        row.last_seen = utcnow()
    for name, row in list(existing.items()):
        if name not in seen:
            node.containers.remove(row)
            del existing[name]

    # ---- routes dari label ----
    specs: dict[str, tuple[str, Any]] = {}
    label_mws: dict[str, Any] = {}
    eps = [e.strip() for e in s.default_entrypoints.split(",") if e.strip()]
    for cname in sorted(existing):
        c = existing[cname]
        res = parse_labels(cname, c.labels, c.ports, eps, s.default_cert_resolver)
        for spec in res.routes:
            if spec.name in specs:
                log.warning("route %s dari %s bentrok dengan %s, dilewati", spec.name, cname, specs[spec.name][0])
                continue
            specs[spec.name] = (cname, spec)
        for k, v in res.middlewares.items():
            label_mws.setdefault(k, v)
    node.label_middlewares = label_mws

    routes = {r.name: r for r in node.routes}
    for name, (cname, spec) in specs.items():
        r = routes.get(name)
        if r is None:
            r = Route(node=node, name=name, source="label")
            db.add(r)
            routes[name] = r
        elif r.source != "label":
            continue  # route manual dengan nama sama -> manual menang
        r.container_name = cname
        if not r.overridden:
            for f in _LABEL_FIELDS:
                setattr(r, f, getattr(spec, f))
    for name, r in list(routes.items()):
        if r.source == "label" and name not in specs and not r.overridden:
            node.routes.remove(r)

    db.flush()
    refresh_node_config(db, node, actor=f"agent:{node.name}")
