"""Rekonsiliasi DNS (pola seperti external-dns).

  desired  = hostname dari semua route aktif  (Route.rule -> Host(...))
  managed  = record yang tercatat di tabel dns_records (milik control-plane)
  actual   = record yang benar-benar ada di provider

Aturan aman:
  * Record buatan manual (tidak ada di tabel) TIDAK pernah diubah/dihapus,
    kecuali CP_DNS_ADOPT_EXISTING=true.
  * Record milik control-plane yang tidak dipakai lagi dihapus bila CP_DNS_DELETE_STALE=true.
  * CP_DNS_DRY_RUN=true -> hanya mencatat rencana.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from .base import DesiredRecord, DnsProvider

log = logging.getLogger(__name__)

_trigger = threading.Event()


def request_dns_sync() -> None:
    """Minta sync DNS secepatnya (dipanggil saat config berubah)."""
    _trigger.set()


@dataclass
class SyncResult:
    started: datetime = field(default_factory=datetime.now)
    dry_run: bool = False
    actions: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


last_result: SyncResult | None = None


def build_providers(s: Settings, db: Session) -> list[DnsProvider]:
    from ..app_settings import cloudflare_dns_token
    from .cloudflare import CloudflareProvider
    from .pihole import PiholeProvider

    providers: list[DnsProvider] = []
    if token := cloudflare_dns_token(db, s):
        providers.append(CloudflareProvider(token, ttl=s.cloudflare_ttl))
    if s.pihole_url and s.pihole_password:
        providers.append(PiholeProvider(s.pihole_url, s.pihole_password, verify_tls=s.pihole_verify_tls))
    return providers


def desired_records(db: Session, s: Settings) -> dict[str, dict[tuple[str, str], DesiredRecord]]:
    from ..labels import hosts_from_rule
    from ..models import Node

    out: dict[str, dict[tuple[str, str], DesiredRecord]] = {"pihole": {}, "cloudflare": {}}
    nodes = db.scalars(select(Node).where(Node.status == "approved").order_by(Node.name)
                       .execution_options(populate_existing=True))  # jangan pakai route lama dari sesi
    for node in nodes:
        ip_int = node.effective_internal_ip
        for r in node.routes:
            if not r.enabled:
                continue
            for host in hosts_from_rule(r.rule):
                if r.dns_internal and ip_int:
                    _put(out["pihole"], DesiredRecord(host, ip_int), node.name)
                if r.cf_ip:
                    # Cloudflare tidak bisa mem-proxy IP private
                    proxied = not r.dns_private and (s.cloudflare_proxied_default if r.dns_proxied is None else r.dns_proxied)
                    _put(out["cloudflare"], DesiredRecord(host, r.cf_ip, proxied=proxied), node.name)
    return out


def _put(bucket: dict, rec: DesiredRecord, node: str) -> None:
    key = (rec.name, rec.type)
    if key in bucket and bucket[key] != rec:
        log.warning("hostname %s didefinisikan di beberapa node, pakai yang pertama (abaikan %s)", rec.name, node)
        return
    bucket[key] = rec


def reconcile(
    db: Session,
    provider: DnsProvider,
    desired: dict[tuple[str, str], DesiredRecord],
    s: Settings,
    res: SyncResult,
) -> None:
    from ..models import DnsRecord

    pname = provider.name
    managed = {(m.name, m.type): m for m in db.scalars(select(DnsRecord).where(DnsRecord.provider == pname))}

    def act(msg: str) -> None:
        res.actions.append(f"[{pname}] {'(dry-run) ' if s.dns_dry_run else ''}{msg}")

    for key, d in sorted(desired.items()):
        try:
            if not provider.supports(d.name):
                continue
            m = managed.get(key)
            existing = provider.get(d.name, d.type)
            same = [e for e in existing if e.content == d.content and (pname != "cloudflare" or e.proxied == d.proxied)]
            if same:
                if m is None:  # isinya sudah persis sama -> aman diambil alih
                    act(f"adopt {d.name} -> {d.content}")
                    if not s.dns_dry_run:
                        db.add(DnsRecord(provider=pname, name=d.name, type=d.type, content=d.content,
                                         proxied=d.proxied, external_id=same[0].external_id))
                elif not s.dns_dry_run:
                    m.content, m.proxied, m.external_id = d.content, d.proxied, same[0].external_id
                continue
            if existing and m is None and not s.dns_adopt_existing:
                act(f"SKIP {d.name}: sudah ada record manual ({existing[0].content}), tidak diubah")
                continue
            if existing:
                target = next((e for e in existing if m and e.external_id == m.external_id), existing[0])
                act(f"update {d.name}: {target.content} -> {d.content}")
                if not s.dns_dry_run:
                    ext = provider.update(target, d)
            else:
                act(f"create {d.name} -> {d.content}{' (proxied)' if d.proxied else ''}")
                if not s.dns_dry_run:
                    ext = provider.create(d)
            if not s.dns_dry_run:
                if m is None:
                    db.add(DnsRecord(provider=pname, name=d.name, type=d.type, content=d.content,
                                     proxied=d.proxied, external_id=ext))
                else:
                    m.content, m.proxied, m.external_id = d.content, d.proxied, ext
        except Exception as e:  # satu record gagal tidak menghentikan yang lain
            res.errors.append(f"[{pname}] {d.name}: {e}")
            log.exception("DNS %s %s gagal", pname, d.name)

    if not s.dns_delete_stale:
        return
    for key, m in sorted(managed.items()):
        if key in desired:
            continue
        try:
            act(f"delete {m.name} ({m.content})")
            if s.dns_dry_run:
                continue
            for e in provider.get(m.name, m.type):
                if e.external_id == m.external_id or e.content == m.content:
                    provider.delete(e)
            db.delete(m)
        except Exception as e:
            res.errors.append(f"[{pname}] delete {m.name}: {e}")
            log.exception("DNS delete %s gagal", m.name)


def run_sync(
    db: Session,
    s: Settings | None = None,
    providers: list[DnsProvider] | None = None,
) -> SyncResult:
    global last_result
    s = s or get_settings()
    res = SyncResult(dry_run=s.dns_dry_run)
    own = providers is None
    providers = build_providers(s, db) if own else providers
    try:
        desired = desired_records(db, s)
        for p in providers:
            try:
                reconcile(db, p, desired.get(p.name, {}), s, res)
            except Exception as e:
                res.errors.append(f"[{p.name}] {e}")
                log.exception("provider %s gagal", p.name)
        if res.actions or res.errors:
            from ..inventory import audit
            audit(db, "dns-sync", "dns.sync", "\n".join(res.actions + res.errors))
        db.commit()
    finally:
        if own:
            for p in providers:
                p.close()
    for line in res.actions:
        log.info(line)
    last_result = res
    return res


class DnsSyncWorker(threading.Thread):
    """Thread background: sync tiap N detik, atau segera saat ada perubahan."""

    def __init__(self, session_factory: Callable[[], Session], interval: int):
        super().__init__(daemon=True, name="dns-sync")
        self.session_factory = session_factory
        self.interval = interval
        self._halt = threading.Event()

    def run(self) -> None:
        while not self._halt.is_set():
            _trigger.wait(timeout=self.interval)
            _trigger.clear()
            if self._halt.is_set():
                break
            try:
                with self.session_factory() as db:
                    run_sync(db)
            except Exception:
                log.exception("DNS sync gagal")

    def stop(self) -> None:
        self._halt.set()
        _trigger.set()
