"""Rekonsiliasi DNS (pola seperti external-dns).

  desired  = hostname dari semua route aktif  (Route.rule -> Host(...))
  managed  = record yang tercatat di tabel dns_records (milik control-plane)
  actual   = record yang benar-benar ada di provider

Aturan aman:
  * Record buatan manual (tidak ada di tabel) TIDAK pernah diubah/dihapus,
    kecuali CP_DNS_ADOPT_EXISTING=true.
  * Label container hanya boleh menerbitkan ke Pi-hole untuk domain di CP_PIHOLE_DOMAINS. (Cloudflare sudah
    dibatasi oleh domain yang bisa dikelola token.)
  * Satu hostname dimiliki satu node (tabel hostname_owners). Node lain tidak bisa merebutnya lewat label.
  * Record milik control-plane yang tidak dipakai lagi dihapus bila CP_DNS_DELETE_STALE=true, setelah
    CP_DNS_DELETE_DELAY detik, supaya container yang sedang dibuat ulang tidak kehilangan DNS-nya.
  * CP_DNS_DRY_RUN=true -> hanya mencatat rencana.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..labels import hosts_from_rule
from ..models import AuditLog, DnsEntry, DnsRecord, HostnameOwner, Node, Route, utcnow
from ..validate import is_hostname, is_ip
from .base import DesiredRecord, DnsProvider

log = logging.getLogger(__name__)

_trigger = threading.Event()
_owner_lock = threading.Lock()  # sync dan pemindahan hostname oleh admin bisa berjalan bersamaan
_sync_lock = threading.RLock()  # hanya satu sync pada satu waktu, karena selama sync satu koneksi database terpakai
# (provider, hostname, tipe) -> sejak kapan record tidak dipakai. Sengaja tidak disimpan di database: setelah server
# restart hitungannya mulai lagi, jadi tidak ada yang dihapus sebelum agent sempat melapor.
_unused_since: dict[tuple[str, str, str], float] = {}


def request_dns_sync() -> None:
    """Minta sync DNS secepatnya (dipanggil saat config berubah)."""
    _trigger.set()


@dataclass
class SyncResult:
    started: datetime = field(default_factory=datetime.now)
    dry_run: bool = False
    actions: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    applied: set[str] = field(default_factory=set)  # bagian dari actions yang benar-benar mengubah provider


class SyncBusy(RuntimeError):
    pass


last_result: SyncResult | None = None


def build_providers(s: Settings) -> list[DnsProvider]:
    from .cloudflare import CloudflareProvider
    from .pihole import PiholeProvider

    providers: list[DnsProvider] = []
    if s.cloudflare_dns_on:
        providers.append(CloudflareProvider(s.cloudflare_api_token, ttl=s.cloudflare_ttl))
    if s.pihole_url and s.pihole_password:
        providers.append(PiholeProvider(s.pihole_url, s.pihole_password, verify_tls=s.pihole_verify_tls))
    return providers


def node_hostname(node: Node, domain: str) -> str:
    """<nama-node>.<domain>. Nama node dipilih agent, jadi diubah menjadi label DNS yang sah; kosong bila tidak bisa."""
    label = re.sub(r"[^a-z0-9-]+", "-", node.name.lower()).strip("-")[:63].strip("-")
    host = f"{label}.{domain}"
    return host if label and domain and is_hostname(host) else ""


NODE_ROUTE = "dns-node"


def ensure_node_routes(db: Session, s: Settings) -> None:
    """Route DNS node untuk tiap node yang disetujui, atau hapus semuanya bila CP_NODE_DNS_DOMAIN kosong.

    Hostname-nya selalu <nama-node>.<domain>. Commit dilakukan pemanggil.
    """
    from ..inventory import audit, refresh_node_config
    from ..labels import host_rule

    domain = s.node_dns_zone
    for node in db.scalars(select(Node).where(Node.status == "approved").order_by(Node.id)):
        host = node_hostname(node, domain)
        own = [r for r in node.routes if r.source == "node"]
        keep = own[0] if host and own else None
        changed = False

        for r in own:
            if r is not keep:  # domain kosong, atau nama node tidak bisa dijadikan hostname
                node.routes.remove(r)
                audit(db, "dns-sync", "route.deleted", f"{node.name}/{r.name}")
                changed = True

        if host and keep is None:
            names, name, i = {r.name for r in node.routes}, NODE_ROUTE, 1
            while name in names:
                i += 1
                name = f"{NODE_ROUTE}-{i}"
            node.routes.append(Route(
                name=name, source="node", rule=host_rule([host]), middlewares=[],
                entrypoints=[e.strip() for e in s.default_entrypoints.split(",") if e.strip()],
                cert_resolver=s.default_cert_resolver, dns_internal=True, dns_private=True,
            ))
            audit(db, "dns-sync", "route.create", f"{node.name}/{name} {host}")
            changed = True
        elif keep is not None and keep.rule != host_rule([host]):  # domain berubah
            keep.rule = host_rule([host])
            audit(db, "dns-sync", "route.update", f"{node.name}/{keep.name} {host}")
            changed = True

        if changed:
            db.flush()
            refresh_node_config(db, node, "dns-sync")


@dataclass(frozen=True)
class Claim:
    """Permintaan satu node atas satu hostname."""
    node: Node
    record: DesiredRecord
    trusted: bool  # route dibuat atau diedit pengguna di server, bukan hanya dari label container
    allowed: bool = True  # False: domainnya tidak boleh diterbitkan lewat label. Hanya dipakai untuk mencatat pemilik


@dataclass(frozen=True)
class HostnameConflict:
    """Node yang meminta hostname milik node lain. DNS-nya tidak dipindah sampai admin menyetujui."""
    provider: str
    name: str
    node_id: int
    node_name: str
    owner_name: str


def _claims(db: Session, s: Settings) -> dict[str, dict[str, list[Claim]]]:
    """provider -> hostname -> permintaan, paling banyak satu per node.

    Urut id node, sehingga node yang lebih dulu terdaftar menang bila seri. Nama node dipilih agent sendiri.
    """
    out: dict[str, dict[str, list[Claim]]] = {"pihole": {}, "cloudflare": {}}
    manual = set(db.scalars(select(DnsEntry.hostname)))  # DNS tambahan selalu menang

    def put(provider: str, node: Node, trusted: bool, rec: DesiredRecord) -> None:
        claims = out[provider].setdefault(rec.name, [])
        allowed = trusted or provider != "pihole" or s.pihole_allows(rec.name)
        for i, c in enumerate(claims):
            if c.node is node:  # beberapa route satu node: isi record dari route pertama
                claims[i] = replace(c, trusted=c.trusted or trusted, allowed=c.allowed or allowed)
                return
        claims.append(Claim(node, rec, trusted, allowed))

    nodes = db.scalars(select(Node).where(Node.status == "approved").order_by(Node.id)
                       .execution_options(populate_existing=True))  # jangan pakai route lama dari sesi
    for node in nodes:
        ip_int = node.effective_internal_ip
        for r in node.routes:
            if not r.enabled:
                continue
            for host in hosts_from_rule(r.rule):
                if host in manual:
                    continue
                if not is_hostname(host):
                    log.warning("hostname %r di node %s tidak valid, DNS-nya dilewati", host, node.name)
                    continue
                trusted = r.source != "label" or r.overridden
                if r.dns_internal and is_ip(ip_int):
                    put("pihole", node, trusted, DesiredRecord(host, ip_int))
                if r.cf_target == "tunnel":
                    if node.tunnel_on:  # tunnel hanya bekerja lewat proxy Cloudflare
                        put("cloudflare", node, trusted, DesiredRecord(host, node.tunnel_target, type="CNAME", proxied=True))
                elif is_ip(r.cf_ip):
                    # Cloudflare tidak bisa mem-proxy IP private
                    proxied = not r.dns_private and (s.cloudflare_proxied_default if r.dns_proxied is None else r.dns_proxied)
                    put("cloudflare", node, trusted, DesiredRecord(host, r.cf_ip, proxied=proxied))
    return out


def _resolve(db: Session, s: Settings) -> tuple[dict[tuple[str, str], Claim], list[HostnameConflict]]:
    """Tentukan satu node per hostname.

    Pemilik yang tercatat selalu menang. Hostname berpindah node hanya lewat keputusan pengguna: route di server
    (bila pemilik lama sudah tidak memakainya) atau persetujuan admin. Label container tidak pernah cukup,
    karena isinya dikendalikan node itu sendiri.
    """
    owners = {(o.provider, o.name): o.node_id for o in
              db.scalars(select(HostnameOwner).execution_options(populate_existing=True))}
    current = {(m.provider, m.name): m.content for m in db.scalars(select(DnsRecord))}
    names = dict(db.execute(select(Node.id, Node.name)).all())
    winners: dict[tuple[str, str], Claim] = {}
    conflicts: list[HostnameConflict] = []
    for provider, hosts in _claims(db, s).items():
        for host, all_claims in hosts.items():
            # Yang tidak boleh terbit tidak menghalangi yang boleh. Bila semuanya tidak boleh, pemiliknya tetap dicatat,
            # supaya hostname internal ini tidak diterbitkan ke Cloudflare oleh node lain.
            claims = [c for c in all_claims if c.allowed] or all_claims
            key = (provider, host)
            owner = owners.get(key)
            trusted = [c for c in claims if c.trusted]
            if owner is not None:
                win = next((c for c in claims if c.node.id == owner), None) or next(iter(trusted), None)
            else:
                # Pemilik sudah dihapus, atau upgrade dari versi tanpa catatan pemilik. Route di server didahulukan,
                # karena IP dilaporkan node sendiri. Setelah itu yang IP-nya sedang terpasang dianggap pemilik.
                installed = [c for c in claims if c.record.content == current.get(key)]
                win = next(iter([c for c in installed if c.trusted] or trusted or installed), None)
                if win is None:
                    # Hostname internal milik node lain tidak boleh diterbitkan ke publik oleh node ini, dan sebaliknya
                    others = {v for (p, h), v in owners.items() if h == host and p != provider}
                    others |= {c.node.id for (p, h), c in winners.items() if h == host and p != provider}
                    owner = next(iter(others), None)
                    win = next((c for c in claims if owner is None or c.node.id in others), None)
            if win is not None:
                winners[key], owner = win, win.node.id
            conflicts += [HostnameConflict(provider, host, c.node.id, c.node.name, names.get(owner, ""))
                          for c in claims if c is not win and c.allowed]
    return winners, conflicts


def blocked_hostnames(db: Session, s: Settings) -> list[str]:
    """Hostname dari label yang tidak diterbitkan ke Pi-hole karena domainnya tidak ada di CP_PIHOLE_DOMAINS."""
    return sorted(h for h, claims in _claims(db, s)["pihole"].items() if not any(c.allowed for c in claims))


def hostname_conflicts(db: Session, s: Settings) -> list[HostnameConflict]:
    return _resolve(db, s)[1]


def _set_owner(db: Session, provider: str, name: str, node_id: int) -> None:
    row = db.get(HostnameOwner, (provider, name)) or HostnameOwner(provider=provider, name=name)
    row.node_id = node_id
    db.add(row)


def move_hostname(db: Session, s: Settings, provider: str, name: str, node_id: int, actor: str) -> bool:
    """Admin memindahkan DNS hostname ke node yang memintanya. False bila permintaan itu tidak ada lagi."""
    from ..inventory import audit

    with _owner_lock:
        c = next((c for c in hostname_conflicts(db, s) if (c.provider, c.name, c.node_id) == (provider, name, node_id)), None)
        if c is None:
            return False
        _set_owner(db, provider, name, node_id)
        audit(db, actor, "dns.move", f"[{provider}] {name}: {c.owner_name or '-'} -> {c.node_name}")
        db.commit()
    request_dns_sync()
    return True


def desired_records(db: Session, s: Settings) -> dict[str, dict[tuple[str, str], DesiredRecord]]:
    """Record yang seharusnya ada. Pemilik tiap hostname ikut dicatat; commit dilakukan pemanggil."""
    out: dict[str, dict[tuple[str, str], DesiredRecord]] = {"pihole": {}, "cloudflare": {}}
    winners, conflicts = _resolve(db, s)
    for (provider, host), c in winners.items():
        _set_owner(db, provider, host, c.node.id)
        if c.allowed:
            out[provider][(host, c.record.type)] = c.record
    for e in db.scalars(select(DnsEntry)):
        if e.pihole:
            out["pihole"][(e.hostname, "A")] = DesiredRecord(e.hostname, e.ip)
        if e.cloudflare:
            out["cloudflare"][(e.hostname, "A")] = DesiredRecord(e.hostname, e.ip, proxied=e.proxied)
    for x in conflicts:
        log.warning("[%s] %s milik node %s, permintaan node %s menunggu admin", x.provider, x.name, x.owner_name, x.node_name)
    return out


def reconcile(
    db: Session,
    provider: DnsProvider,
    desired: dict[tuple[str, str], DesiredRecord],
    s: Settings,
    res: SyncResult,
) -> None:
    pname = provider.name
    managed = {(m.name, m.type): m for m in db.scalars(select(DnsRecord).where(DnsRecord.provider == pname))}

    def act(msg: str) -> str:
        res.actions.append(f"[{pname}] {'(simulasi) ' if s.dns_dry_run else ''}{msg}")
        return res.actions[-1]

    for key in desired:
        _unused_since.pop((pname, *key), None)

    def remove(key: tuple[str, str], m: DnsRecord) -> None:
        line = act(f"hapus {m.name} ({m.content})")
        if s.dns_dry_run:
            return
        for e in provider.get(m.name, m.type):
            if e.external_id == m.external_id or e.content == m.content:
                provider.delete(e)
        db.delete(m)
        del managed[key]
        res.applied.add(line)
        _unused_since.pop((pname, *key), None)

    # Hostname yang berganti tipe (A <-> CNAME saat pindah ke/dari tunnel): record lama dihapus lebih dulu, karena
    # Cloudflare menolak CNAME selama masih ada record lain dengan nama yang sama. Record lamanya sudah salah alamat.
    names = {name for name, _ in desired}
    if s.dns_delete_stale:
        for key, m in sorted(managed.items()):
            if key not in desired and m.name in names:
                try:
                    remove(key, m)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    raise
                except Exception as e:
                    res.errors.append(f"[{pname}] hapus {m.name}: {e}")
                    log.exception("DNS delete %s gagal", m.name)

    for key, d in sorted(desired.items()):
        try:
            if not provider.supports(d.name):
                continue
            m = managed.get(key)
            existing = provider.get(d.name, d.type)
            same = [e for e in existing if e.content == d.content and (pname != "cloudflare" or e.proxied == d.proxied)]
            if same:
                if m is None and not s.dns_adopt_existing:
                    continue  # record manual yang kebetulan sama: jangan dicatat sebagai milik control-plane
                if m is None:
                    line = act(f"ambil alih {d.name} -> {d.content}")
                    if not s.dns_dry_run:
                        res.applied.add(line)
                        db.add(DnsRecord(provider=pname, name=d.name, type=d.type, content=d.content,
                                         proxied=d.proxied, external_id=same[0].external_id))
                elif not s.dns_dry_run:
                    m.content, m.proxied, m.external_id = d.content, d.proxied, same[0].external_id
                continue
            if existing and m is None and not s.dns_adopt_existing:
                act(f"dilewati {d.name}: sudah ada record manual ({existing[0].content}), tidak diubah")
                continue
            if existing:
                target = next((e for e in existing if m and e.external_id == m.external_id), existing[0])
                line = act(f"ubah {d.name}: {target.content} -> {d.content}")
                if not s.dns_dry_run:
                    ext = provider.update(target, d)
            else:
                line = act(f"buat {d.name} -> {d.content}{' (lewat proxy)' if d.proxied else ''}")
                if not s.dns_dry_run:
                    ext = provider.create(d)
            if not s.dns_dry_run:
                res.applied.add(line)
                if m is None:
                    db.add(DnsRecord(provider=pname, name=d.name, type=d.type, content=d.content,
                                     proxied=d.proxied, external_id=ext))
                else:
                    m.content, m.proxied, m.external_id = d.content, d.proxied, ext
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise  # penyedia tidak terjangkau: jangan menunggu lagi untuk setiap record
        except Exception as e:  # satu record gagal tidak menghentikan yang lain
            res.errors.append(f"[{pname}] {d.name}: {e}")
            log.exception("DNS %s %s gagal", pname, d.name)

    if not s.dns_delete_stale:
        return
    for key, m in sorted(managed.items()):
        if key in desired or m.name in names:  # yang berganti tipe sudah ditangani di atas
            continue
        now = time.monotonic()
        unused = now - _unused_since.setdefault((pname, *key), now)
        if unused < s.dns_delete_delay:
            act(f"tunda hapus {m.name} ({m.content}): tidak dipakai, dihapus setelah {s.dns_delete_delay} detik")
            continue
        try:
            remove(key, m)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise
        except Exception as e:
            res.errors.append(f"[{pname}] hapus {m.name}: {e}")
            log.exception("DNS delete %s gagal", m.name)


def sync_now(db: Session) -> SyncResult:
    """Sync atas permintaan pengguna. Ditolak bila sync lain sedang berjalan, supaya permintaan tidak menumpuk."""
    if not _sync_lock.acquire(blocking=False):
        raise SyncBusy("sync DNS lain sedang berjalan")
    try:
        return run_sync(db)
    finally:
        _sync_lock.release()


def run_sync(
    db: Session,
    s: Settings | None = None,
    providers: list[DnsProvider] | None = None,
) -> SyncResult:
    with _sync_lock:  # worker menunggu giliran di sini, sebelum memakai koneksi database
        return _run_sync(db, s, providers)


def _run_sync(db: Session, s: Settings | None, providers: list[DnsProvider] | None) -> SyncResult:
    global last_result
    s = s or get_settings()
    res = SyncResult(dry_run=s.dns_dry_run)
    own = providers is None
    providers = build_providers(s) if own else providers
    try:
        with _owner_lock:
            ensure_node_routes(db, s)
            desired = desired_records(db, s)
            db.commit()  # simpan pemilik hostname sebelum memanggil jaringan, supaya database tidak terkunci lama
        if s.cloudflare_dns_on:
            from ..tunnel import sync_tunnels
            try:
                sync_tunnels(db, s, desired["cloudflare"], res)
            except Exception as e:
                res.errors.append(f"[cloudflare] tunnel: {str(e) or type(e).__name__}")
                log.exception("sync tunnel gagal")
        for p in providers:
            try:
                reconcile(db, p, desired.get(p.name, {}), s, res)
            except Exception as e:
                res.errors.append(f"[{p.name}] {str(e) or type(e).__name__}")
                log.exception("provider %s gagal", p.name)
        # Rencana, record yang dilewati, dan error yang sama berulang di setiap sync, jadi cukup dicatat saat pertama muncul
        seen = {*last_result.actions, *last_result.errors} if last_result else set()
        news = [x for x in res.actions + res.errors if x in res.applied or x not in seen]
        if news:
            from ..inventory import audit
            audit(db, "dns-sync", "dns.sync", "\n".join(news))
        db.commit()
    finally:
        if own:
            for p in providers:
                p.close()
    for line in news:
        log.info(line)
    last_result = res
    return res


def prune_audit(db: Session, s: Settings | None = None) -> None:
    """Hapus riwayat yang lebih tua dari CP_AUDIT_KEEP_DAYS."""
    days = (s or get_settings()).audit_keep_days
    if days > 0:
        db.execute(delete(AuditLog).where(AuditLog.at < utcnow() - timedelta(days=days)))
        db.commit()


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
                    prune_audit(db)
            except Exception:
                log.exception("DNS sync gagal")

    def stop(self) -> None:
        self._halt.set()
        _trigger.set()
