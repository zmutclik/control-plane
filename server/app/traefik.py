"""Membangun dynamic config Traefik untuk satu node."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .certs import best_certificate, decrypt_key
from .config import get_settings
from .labels import default_port, hosts_from_rule
from .models import AccessList, Certificate, Container, Middleware, Node, Route
from .validate import why_unsendable


# Nama middleware bawaan; definisi dari admin atau label dengan nama ini diabaikan
PRIVATE_MIDDLEWARE = "cp-private-only"
# serversTransport untuk route dengan skip_tls_verify
INSECURE_TRANSPORT = "cp-skip-tls-verify"
# Middleware daftar akses: cp-access-<id>-ip dan cp-access-<id>-auth. Router kedua (login) bernama <route>-cp-auth
ACCESS_PREFIX = "cp-access-"
AUTH_ROUTER_SUFFIX = "-cp-auth"
# Pengunjung lewat Cloudflare Tunnel masuk ke entrypoint ini (127.0.0.1, lihat deploy/node/docker-compose.yml).
# Router-nya bernama <route>-cp-tunnel
TUNNEL_ENTRYPOINT = "cp-tunnel"
TUNNEL_ROUTER_SUFFIX = "-cp-tunnel"
# Semua koneksi di entrypoint tunnel datang dari cloudflared di 127.0.0.1, jadi IP pengunjung diambil dari
# X-Forwarded-For: alamat paling kanan yang bukan loopback (ditambahkan Cloudflare, tidak bisa dipalsukan pengunjung)
_LOOPBACK = ["127.0.0.0/8", "::1/128"]


def access_middlewares(acl: AccessList) -> dict[str, Any]:
    """Middleware Traefik untuk satu daftar akses, kunci "ip" dan/atau "auth"."""
    out: dict[str, Any] = {}
    if acl.allow:
        out["ip"] = (f"{ACCESS_PREFIX}{acl.id}-ip", {"ipAllowList": {"sourceRange": list(acl.allow)}})
    if acl.users:
        auth = {"users": [f"{u['username']}:{u['hash']}" for u in acl.users], "realm": acl.name}
        if not acl.pass_auth:
            auth["removeHeader"] = True
        out["auth"] = (f"{ACCESS_PREFIX}{acl.id}-auth", {"basicAuth": auth})
    return out


def tunnel_access_middlewares(acl: AccessList, either: bool) -> list[tuple[str, Any]]:
    """Middleware daftar akses untuk router tunnel.

    ClientIP() di aturan router hanya melihat alamat koneksi (cloudflared), jadi "Cukup salah satu" tidak bisa dipisah
    menjadi dua router. Pengunjung lewat tunnel selalu diminta login; dari LAN tetap bisa masuk lewat IP.
    """
    acl_mws = access_middlewares(acl)
    out = []
    if "ip" in acl_mws and not either:
        name, cfg = acl_mws["ip"]
        out.append((f"{name}-tunnel", {"ipAllowList": {**cfg["ipAllowList"], "ipStrategy": {"excludedIPs": _LOOPBACK}}}))
    if "auth" in acl_mws:
        out.append(acl_mws["auth"])
    return out


def _client_ip_rule(rule: str, allow: list[str]) -> str:
    return f"({rule}) && ({' || '.join(f'ClientIP(`{ip}`)' for ip in allow)})"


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


def is_unsafe(route: Route, url: str) -> bool:
    """Route dari label (atau dari versi lama) yang isinya tidak boleh dikirim ke node."""
    return why_unsendable([route.name, route.rule, route.entrypoints, route.middlewares, route.cert_resolver, url]) != ""


def redact_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Salinan config untuk ditampilkan ke admin, tanpa isi sertifikat dan private key."""
    certs = (cfg.get("tls") or {}).get("certificates")
    if not certs:
        return cfg
    hidden = [{"certFile": "(isi sertifikat disembunyikan)", "keyFile": "(private key disembunyikan)"} for _ in certs]
    return {**cfg, "tls": {**cfg["tls"], "certificates": hidden}}


def build_config(
    node: Node, routes: list[Route], global_middlewares: list[Middleware],
    certificates: list[Certificate] | None = None,
) -> dict[str, Any]:
    allowed = [c for c in certificates or [] if any(n.id == node.id for n in c.nodes)]
    used: dict[int, Certificate] = {}
    containers = {c.name: c for c in node.containers}
    routers: dict[str, Any] = {}
    services: dict[str, Any] = {}
    access: dict[str, Any] = {}

    for r in sorted(routes, key=lambda x: x.name):
        if not r.enabled:
            continue
        url = resolve_target(r, node, containers)
        if not url or is_unsafe(r, url):
            continue
        router: dict[str, Any] = {"rule": r.rule, "service": r.name}
        if r.entrypoints:
            router["entryPoints"] = list(r.entrypoints)
        # Paling depan, supaya pengunjung dari luar ditolak sebelum middleware lain berjalan
        private = [PRIVATE_MIDDLEWARE] if r.dns_private and r.private_restrict else []
        acl = access_middlewares(r.access_list) if r.access_list else {}
        access.update(acl.values())
        either = r.access_list is not None and r.access_list.satisfy_any and len(acl) == 2
        # "Cukup salah satu": router ini untuk IP yang diizinkan (tanpa login), router -cp-auth untuk yang lain
        mws = private + ([] if either else [m for m, _ in acl.values()]) + list(r.middlewares or [])
        if either:
            router["rule"] = _client_ip_rule(r.rule, r.access_list.allow)
        if mws:
            router["middlewares"] = mws
        if r.priority is not None:
            # Router IP harus menang dari router login, jadi prioritasnya satu lebih tinggi
            router["priority"] = r.priority + 1 if either else r.priority
        if r.tls:
            own = [best_certificate(allowed, h) for h in hosts_from_rule(r.rule)]
            used.update({c.id: c for c in own if c})
            # semua hostname sudah punya sertifikat sendiri -> tidak perlu minta ke Let's Encrypt
            need_resolver = r.cert_resolver and not (own and all(own))
            router["tls"] = {"certResolver": r.cert_resolver} if need_resolver else {}
        routers[r.name] = router
        if either:
            auth_router = {**router, "rule": r.rule, "middlewares": private + [acl["auth"][0]] + list(r.middlewares or [])}
            if r.priority is not None:
                auth_router["priority"] = r.priority
            routers[r.name + AUTH_ROUTER_SUFFIX] = auth_router
        if r.cf_target == "tunnel" and node.tunnel_on:
            # TLS sudah diselesaikan Cloudflare; cloudflared mengirim HTTP biasa ke 127.0.0.1
            tunnel_acl = tunnel_access_middlewares(r.access_list, either) if r.access_list else []
            access.update(tunnel_acl)
            t = {"rule": r.rule, "service": r.name, "entryPoints": [TUNNEL_ENTRYPOINT],
                 # Menang dari router tanpa entrypoint (yang ikut mendengar di semua entrypoint) dengan aturan sama
                 "priority": (r.priority if r.priority is not None else len(r.rule)) + 10}
            if mws := [m for m, _ in tunnel_acl] + list(r.middlewares or []):
                t["middlewares"] = mws
            routers[r.name + TUNNEL_ROUTER_SUFFIX] = t

        lb: dict[str, Any] = {"servers": [{"url": url}]}
        if not r.pass_host_header:
            lb["passHostHeader"] = False
        if r.skip_tls_verify and url.startswith("https://"):
            lb["serversTransport"] = INSECURE_TRANSPORT
        services[r.name] = {"loadBalancer": lb}

    middlewares: dict[str, Any] = {}
    for m in global_middlewares:
        middlewares[m.name] = m.config
    for name, cfg in (node.label_middlewares or {}).items():
        middlewares.setdefault(name, cfg)  # middleware global menang bila nama sama
    middlewares.update(access)  # nama bawaan: definisi lain dengan nama ini diabaikan
    if any(PRIVATE_MIDDLEWARE in r.get("middlewares", []) for r in routers.values()):
        ranges = [x.strip() for x in get_settings().private_ranges.split(",") if x.strip()]
        middlewares[PRIVATE_MIDDLEWARE] = {"ipAllowList": {"sourceRange": ranges}}

    # Router yang memakai middleware terbuang ini ditolak Traefik, jadi tidak terbuka tanpa perlindungan
    middlewares = {k: v for k, v in middlewares.items() if not why_unsendable({k: v})}

    http: dict[str, Any] = {}
    if routers:
        http["routers"] = routers
        http["services"] = services
    if middlewares:
        http["middlewares"] = middlewares
    if any("serversTransport" in s["loadBalancer"] for s in services.values()):
        http["serversTransports"] = {INSECURE_TRANSPORT: {"insecureSkipVerify": True}}
    cfg: dict[str, Any] = {"http": http} if http else {}
    if used:
        # Traefik menerima isi PEM langsung, jadi config dan sertifikat terpasang dalam satu penulisan file
        cfg["tls"] = {"certificates": [
            {"certFile": c.cert_pem, "keyFile": decrypt_key(c.key_pem)} for _, c in sorted(used.items())
        ]}
    return cfg


def config_hash(cfg: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
