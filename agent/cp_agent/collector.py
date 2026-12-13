"""Mengumpulkan info host & container dari Docker (cukup akses read-only ke docker.sock)."""
from __future__ import annotations

import array
import fcntl
import platform
import re
import socket
import struct
from typing import Any

_SIOCGIFCONF = 0x8912
_IFREQ_SIZE = 40  # sizeof(struct ifreq) di Linux 64-bit
# Interface buatan Docker: alamatnya hanya berlaku di dalam VM itu sendiri
_DOCKER_IFACE = re.compile(r"^(docker\d+|docker_gwbridge|br-[0-9a-f]{12}|veth.*)$")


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


def _ipv4_interfaces() -> list[tuple[str, str]]:
    """(interface, IPv4) yang aktif di host, termasuk alamat tambahan pada interface yang sama."""
    buf = array.array("B", bytes(_IFREQ_SIZE * 512))
    addr, length = buf.buffer_info()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        res = fcntl.ioctl(s.fileno(), _SIOCGIFCONF, struct.pack("iL", length, addr))
    used = struct.unpack("iL", res)[0]
    data = buf.tobytes()[:used]
    return [(data[i:i + 16].split(b"\0", 1)[0].decode(errors="replace"), socket.inet_ntoa(data[i + 20:i + 24]))
            for i in range(0, used, _IFREQ_SIZE)]


def host_ips() -> list[dict[str, str]]:
    """IP milik VM yang bisa dipilih di server, tanpa loopback dan bridge Docker."""
    try:
        found = _ipv4_interfaces()
    except OSError:
        return []
    return [{"iface": iface, "ip": ip} for iface, ip in found
            if not ip.startswith("127.") and not _DOCKER_IFACE.match(iface)]


def host_info(client) -> dict[str, Any]:
    info: dict[str, Any] = {"hostname": socket.gethostname(), "arch": platform.machine(), "ips": host_ips()}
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
