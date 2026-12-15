"""Mengubah label Docker container menjadi route.

Didukung:
  * Label standar Traefik:
      traefik.enable=true
      traefik.http.routers.<r>.rule / entrypoints / middlewares / tls / tls.certresolver
                                  / service / priority
      traefik.http.services.<s>.loadbalancer.server.port / .scheme / .passhostheader
      traefik.http.middlewares.<m>.<...>
  * Label ringkas control-plane (tanpa perlu label traefik sama sekali):
      control-plane.host=simrs.rs.local[,alias.rs.local]
      control-plane.port=8080
  * Pengaturan DNS per container:
      control-plane.dns.internal=true|false   (Pi-hole, default true)
      control-plane.dns.public=true|false     (Cloudflare ke IP publik node, default false)
      control-plane.dns.private=true|false    (Cloudflare ke IP internal node, default false; menang atas tunnel dan public)
      control-plane.dns.tunnel=true|false     (Cloudflare lewat tunnel node, default false; menang atas public)
      control-plane.private.restrict=true|false  (route private hanya untuk LAN/Tailscale, default true)
      control-plane.dns.proxied=true|false    (Cloudflare proxy / awan oranye)

Key label Traefik bersifat case-insensitive, jadi semua key dinormalisasi ke huruf kecil.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_HOST_RE = re.compile(r"Host\s*\(([^()]*)\)", re.IGNORECASE)
_TICK_RE = re.compile(r"[`\"']([^`\"']+)[`\"']")

# Opsi Traefik terdalam jauh di bawah ini. Tiap bagian key menjadi satu tingkat dict di database,
# dan dict yang terlalu dalam tidak bisa dibaca lagi.
_MAX_KEY_PARTS = 20

# Field middleware yang di Traefik bertipe list (di label ditulis dipisah koma)
_LIST_KEYS = {
    "users", "sourcerange", "ips", "excludedips", "prefixes",
    "accesscontrolallowmethods", "accesscontrolallowheaders",
    "accesscontrolalloworiginlist", "accesscontrolexposeheaders",
}


@dataclass
class RouteSpec:
    name: str
    rule: str
    entrypoints: list[str] = field(default_factory=list)
    middlewares: list[str] = field(default_factory=list)
    priority: int | None = None
    tls: bool = True
    cert_resolver: str = ""
    container_port: int | None = None
    scheme: str = "http"
    pass_host_header: bool = True
    dns_internal: bool = False
    dns_public: bool = False
    dns_private: bool = False
    dns_tunnel: bool = False
    private_restrict: bool = True
    dns_proxied: bool | None = None


@dataclass
class LabelResult:
    routes: list[RouteSpec] = field(default_factory=list)
    middlewares: dict[str, dict[str, Any]] = field(default_factory=dict)


def hosts_from_rule(rule: str) -> list[str]:
    """Ambil semua hostname dari rule, mis. Host(`a.rs.local`) || Host(`b`, `c`)."""
    hosts: dict[str, None] = {}  # dict menjaga urutan dan membuang yang kembar
    for group in _HOST_RE.findall(rule or ""):
        for h in _TICK_RE.findall(group):
            h = h.strip().lower().rstrip(".")
            if h:
                hosts[h] = None
    return list(hosts)


def host_rule(hosts: list[str]) -> str:
    return " || ".join(f"Host(`{h}`)" for h in hosts)


def _bool(v: str | None, default: bool | None = None) -> bool | None:
    if v is None:
        return default
    return str(v).strip().lower() in {"1", "true", "yes", "on"}


def _csv(v: str | None) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def _scalar(v: str) -> Any:
    low = v.strip().lower()
    if low in {"true", "false"}:
        return low == "true"
    if re.fullmatch(r"-?\d+", v.strip()):
        return int(v)
    return v


def _strip_provider(name: str) -> str:
    # "auth@docker" -> "auth" : sekarang semua berasal dari provider file yang sama
    return name.split("@", 1)[0] if name.endswith("@docker") else name


def _set_nested(d: dict, keys: list[str], value: Any) -> None:
    for k in keys[:-1]:
        d = d.setdefault(k, {})
        if not isinstance(d, dict):  # konflik key, abaikan
            return
    last = keys[-1]
    d[last] = _csv(value) if last.lower() in _LIST_KEYS else _scalar(value)


def _is_secure(entrypoints: list[str]) -> bool:
    return any(e.lower() in {"websecure", "https"} for e in entrypoints)


def default_port(ports: list[dict]) -> int | None:
    """Seperti Traefik: bila container hanya punya satu port, pakai itu."""
    private = sorted({int(p["private"]) for p in ports if p.get("protocol", "tcp") == "tcp"})
    return private[0] if len(private) == 1 else None


def parse_labels(
    container_name: str,
    labels: dict[str, str],
    ports: list[dict] | None = None,
    default_entrypoints: list[str] | None = None,
    default_cert_resolver: str = "",
) -> LabelResult:
    ports = ports or []
    lab = {k.lower(): v for k, v in (labels or {}).items()}
    original: dict[str, str] = {}
    for k in labels or {}:
        original.setdefault(k.lower(), k)
    result = LabelResult()

    dns_internal = _bool(lab.get("control-plane.dns.internal"), False)
    dns_public = _bool(lab.get("control-plane.dns.public"), False)
    dns_private = _bool(lab.get("control-plane.dns.private"), False)
    dns_tunnel = _bool(lab.get("control-plane.dns.tunnel"), False) and not dns_private
    private_restrict = _bool(lab.get("control-plane.private.restrict"), True)
    dns_proxied = _bool(lab.get("control-plane.dns.proxied"), None)
    eps_default = list(default_entrypoints or [])

    def base(name: str, rule: str) -> RouteSpec:
        return RouteSpec(
            name=name, rule=rule, entrypoints=list(eps_default),
            cert_resolver=default_cert_resolver,
            dns_internal=bool(dns_internal), dns_public=bool(dns_public and not dns_private and not dns_tunnel),
            dns_private=bool(dns_private), dns_tunnel=bool(dns_tunnel), private_restrict=bool(private_restrict), dns_proxied=dns_proxied,
        )

    # ---- 1. Label ringkas control-plane.host ----
    if lab.get("control-plane.host"):
        spec = base(container_name, host_rule(_csv(lab["control-plane.host"])))
        port = lab.get("control-plane.port")
        spec.container_port = int(port) if port and port.isdigit() else default_port(ports)
        if lab.get("control-plane.entrypoints"):
            spec.entrypoints = _csv(lab["control-plane.entrypoints"])
        spec.tls = bool(_bool(lab.get("control-plane.tls"), _is_secure(spec.entrypoints)))
        if not spec.tls:
            spec.cert_resolver = ""
        result.routes.append(spec)

    # ---- 2. Label standar Traefik ----
    if not _bool(lab.get("traefik.enable"), False):
        return result

    routers: dict[str, dict[str, str]] = {}
    services: dict[str, dict[str, str]] = {}
    for key, val in lab.items():
        parts = key.split(".")
        if not 5 <= len(parts) <= _MAX_KEY_PARTS or parts[0] != "traefik" or parts[1] != "http":
            continue
        kind, obj, rest = parts[2], parts[3], parts[4:]
        if kind == "routers":
            routers.setdefault(obj, {})[".".join(rest)] = val
        elif kind == "services":
            services.setdefault(obj, {})[".".join(rest)] = val
        elif kind == "middlewares":
            # pakai key asli (bukan lowercase) agar camelCase tetap terbaca rapi
            _set_nested(result.middlewares.setdefault(obj, {}), original[key].split(".")[4:], val)

    for rname, r in sorted(routers.items()):
        if not r.get("rule"):
            continue
        spec = base(rname, r["rule"])
        if "entrypoints" in r:
            spec.entrypoints = _csv(r["entrypoints"])
        spec.middlewares = [_strip_provider(m) for m in _csv(r.get("middlewares"))]
        if r.get("priority", "").isdigit():
            spec.priority = int(r["priority"])
        has_tls_keys = any(k == "tls" or k.startswith("tls.") for k in r)
        spec.tls = bool(_bool(r.get("tls"), True)) if has_tls_keys else _is_secure(spec.entrypoints)
        spec.cert_resolver = r.get("tls.certresolver", spec.cert_resolver if spec.tls else "")

        svc_name = r.get("service") or (next(iter(services)) if len(services) == 1 else rname)
        svc = services.get(svc_name.lower(), {})
        port = svc.get("loadbalancer.server.port")
        spec.container_port = int(port) if port and port.isdigit() else default_port(ports)
        spec.scheme = svc.get("loadbalancer.server.scheme", "http")
        spec.pass_host_header = bool(_bool(svc.get("loadbalancer.passhostheader"), True))
        result.routes.append(spec)

    return result
