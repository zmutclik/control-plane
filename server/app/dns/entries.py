"""DNS tambahan: hostname -> IP untuk server tanpa agent (tanpa Docker)."""
from __future__ import annotations

import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..inventory import audit
from ..models import DnsEntry
from ..validate import is_hostname
from .sync import request_dns_sync


class EntryError(ValueError):
    pass


def save_entry(db: Session, hostname: str, ip: str, pihole: bool, cloudflare: bool, proxied: bool, actor: str) -> DnsEntry:
    """Buat, atau ubah bila hostname sudah ada."""
    hostname = hostname.strip().lower().rstrip(".")
    if not is_hostname(hostname) or "." not in hostname:
        raise EntryError("hostname tidak valid")
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except ValueError:
        raise EntryError("IP harus IPv4") from None
    if not (pihole or cloudflare):
        raise EntryError("pilih Pi-hole, Cloudflare, atau keduanya")
    proxied = cloudflare and proxied
    if proxied and not addr.is_global:
        raise EntryError("Cloudflare tidak bisa mem-proxy IP private")
    e = db.scalar(select(DnsEntry).where(DnsEntry.hostname == hostname))
    action = "dns.entry.update" if e else "dns.entry.create"
    if e is None:
        e = DnsEntry(hostname=hostname)
        db.add(e)
    e.ip, e.pihole, e.cloudflare, e.proxied = str(addr), pihole, cloudflare, proxied
    audit(db, actor, action, f"{hostname} -> {addr}")
    db.commit()
    request_dns_sync()
    return e


def delete_entry(db: Session, e: DnsEntry, actor: str) -> None:
    db.delete(e)
    audit(db, actor, "dns.entry.delete", e.hostname)
    db.commit()
    request_dns_sync()
