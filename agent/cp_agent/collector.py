"""Mengumpulkan info host & container dari Docker (cukup akses read-only ke docker.sock)."""
from __future__ import annotations

import platform
import socket
from typing import Any


def _ports(attrs: dict) -> list[dict[str, Any]]:
    ns_ports = (attrs.get("NetworkSettings") or {}).get("Ports") or {}
    bindings = (attrs.get("HostConfig") or {}).get("PortBindings") or {}
    exposed = (attrs.get("Config") or {}).get("ExposedPorts") or {}
    out = []
    for key in sorted(set(ns_ports) | set(bindings) | set(exposed)):
        private, _, proto = key.partition("/")
        if not private.isdigit():
            continue
        binds = ns_ports.get(key) or bindings.get(key) or []
        public = None
        for b in binds:  # utamakan binding IPv4
            hp = (b or {}).get("HostPort")
            if hp and hp.isdigit():
                public = int(hp)
                if ":" not in (b.get("HostIp") or ""):
                    break
        out.append({"private": int(private), "public": public, "protocol": proto or "tcp"})
    return out


def _networks(attrs: dict) -> dict[str, str]:
    nets = (attrs.get("NetworkSettings") or {}).get("Networks") or {}
    out = {name: (n or {}).get("IPAddress", "") for name, n in nets.items()}
    if (attrs.get("HostConfig") or {}).get("NetworkMode") == "host":
        out["host"] = ""
    return out


def container_to_dict(attrs: dict) -> dict[str, Any]:
    return {
        "id": attrs.get("Id", "")[:12],
        "name": attrs.get("Name", "").lstrip("/"),
        "image": (attrs.get("Config") or {}).get("Image", ""),
        "state": (attrs.get("State") or {}).get("Status", ""),
        "labels": (attrs.get("Config") or {}).get("Labels") or {},
        "ports": _ports(attrs),
        "networks": _networks(attrs),
    }


def collect_containers(client) -> list[dict[str, Any]]:
    return [container_to_dict(c.attrs) for c in client.containers.list(all=True)]


def host_info(client) -> dict[str, Any]:
    info: dict[str, Any] = {"hostname": socket.gethostname(), "arch": platform.machine()}
    try:
        d = client.info()
        info.update({
            "os": d.get("OperatingSystem", ""),
            "kernel": d.get("KernelVersion", ""),
            "docker": d.get("ServerVersion", ""),
            "cpus": d.get("NCPU"),
            "mem_gb": round((d.get("MemTotal") or 0) / 1024**3, 1),
            "containers_running": d.get("ContainersRunning"),
        })
    except Exception:  # docker tidak bisa dihubungi -> kirim info dasar saja
        pass
    return info
