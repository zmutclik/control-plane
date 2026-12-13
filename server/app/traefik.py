"""Membangun dynamic config Traefik untuk satu node."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .labels import default_port
from .models import Container, Middleware, Node, Route


def resolve_target(route: Route, node: Node, containers: dict[str, Container]) -> str | None:
    """URL backend untuk route, atau None bila tujuan tidak tersedia (container mati/hilang)."""
    if route.target_url:
        return route.target_url.rstrip("/")
    c = containers.get(route.container_name)
    if c is None or c.state != "running":
        return None
    port = route.container_port or default_port(c.ports) or 80
    scheme = route.scheme or "http"

    # 0) Container memakai network_mode: host -> port langsung di IP host
    if "host" in c.networks:
        return f"{scheme}://{node.effective_internal_ip or '127.0.0.1'}:{port}"
    # 1) Container satu network dengan Traefik -> pakai IP container langsung
    if node.docker_network and c.networks.get(node.docker_network):
        return f"{scheme}://{c.networks[node.docker_network]}:{port}"
    # 2) Port di-publish ke host -> pakai IP host
    for p in c.ports:
        if int(p.get("private", 0)) == port and p.get("public"):
            host = node.effective_internal_ip or "127.0.0.1"
            return f"{scheme}://{host}:{p['public']}"
    # 3) Fallback: IP container di network mana pun
    for ip in c.networks.values():
        if ip:
            return f"{scheme}://{ip}:{port}"
    return None


def build_config(node: Node, routes: list[Route], global_middlewares: list[Middleware]) -> dict[str, Any]:
    containers = {c.name: c for c in node.containers}
    routers: dict[str, Any] = {}
    services: dict[str, Any] = {}

    for r in sorted(routes, key=lambda x: x.name):
        if not r.enabled:
            continue
        url = resolve_target(r, node, containers)
        if not url:
            continue
        router: dict[str, Any] = {"rule": r.rule, "service": r.name}
        if r.entrypoints:
            router["entryPoints"] = list(r.entrypoints)
        if r.middlewares:
            router["middlewares"] = list(r.middlewares)
        if r.priority is not None:
            router["priority"] = r.priority
        if r.tls:
            router["tls"] = {"certResolver": r.cert_resolver} if r.cert_resolver else {}
        routers[r.name] = router

        lb: dict[str, Any] = {"servers": [{"url": url}]}
        if not r.pass_host_header:
            lb["passHostHeader"] = False
        services[r.name] = {"loadBalancer": lb}

    middlewares: dict[str, Any] = {}
    for m in global_middlewares:
        middlewares[m.name] = m.config
    for name, cfg in (node.label_middlewares or {}).items():
        middlewares.setdefault(name, cfg)  # middleware global menang bila nama sama

    http: dict[str, Any] = {}
    if routers:
        http["routers"] = routers
        http["services"] = services
    if middlewares:
        http["middlewares"] = middlewares
    return {"http": http} if http else {}


def config_hash(cfg: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
