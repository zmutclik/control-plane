"""Trafik DNS 24 jam terakhir: query ke Pi-hole (lokal) dan ke nameserver Cloudflare (publik).

Hanya dibaca saat halaman dibuka, tidak disimpan di database. Hasilnya diingat sebentar supaya
membuka halaman berkali-kali tidak membebani Pi-hole dan kuota API Cloudflare.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import Settings
from ..models import DnsRecord, DnsTrafficDay
from .cloudflare import CloudflareError, CloudflareProvider
from .pihole import PiholeProvider

log = logging.getLogger(__name__)

CACHE_SECONDS = 60
MAX_HOSTS = 200  # Pi-hole ditanya satu per satu per hostname
_cache: tuple[float, tuple, dict] | None = None
_lock = threading.Lock()


def _err(e: Exception) -> str:
    return str(e)[:300] or type(e).__name__


def pihole_traffic(p: PiholeProvider, hosts: list[str], now: float) -> dict:
    st = p.stats()
    q = st["summary"].get("queries") or {}
    since = int(now - 86400)
    with ThreadPoolExecutor(max_workers=8) as pool:
        counts = dict(zip(hosts, pool.map(lambda h: p.query_count(h, since), hosts)))
    return {
        "total": int(q.get("total") or 0), "blocked": int(q.get("blocked") or 0),
        "percent_blocked": float(q.get("percent_blocked") or 0), "cached": int(q.get("cached") or 0),
        "forwarded": int(q.get("forwarded") or 0), "unique_domains": int(q.get("unique_domains") or 0),
        "clients": int((st["summary"].get("clients") or {}).get("active") or 0),
        "top_domains": [(d.get("domain", ""), int(d.get("count") or 0)) for d in st["domains"]],
        "top_blocked": [(d.get("domain", ""), int(d.get("count") or 0)) for d in st["blocked"]],
        "top_clients": [(c.get("name") or c.get("ip", ""), c.get("ip", ""), int(c.get("count") or 0)) for c in st["clients"]],
        "hosts": counts,
    }


def cloudflare_traffic(p: CloudflareProvider, hosts: list[str], now: float, limit: int = 1000) -> dict:
    until = datetime.fromtimestamp(now, timezone.utc).replace(microsecond=0)
    since = until - timedelta(hours=24)
    iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    by_zone: dict[str, list[str]] = {}
    names = {zid: zname for zname, zid in p.zones().items()}
    for h in hosts:
        if zid := p.zone_for(h):
            by_zone.setdefault(zid, []).append(h)
    zones, counts = [], {}
    for zid, zhosts in sorted(by_zone.items(), key=lambda z: names.get(z[0], "")):
        z = {"name": names.get(zid, zid), "total": 0, "top": [], "error": ""}
        try:
            total, top = p.dns_analytics(zid, iso(since), iso(until), limit)
        except Exception as e:  # noqa: BLE001 - satu zone gagal tidak menghentikan yang lain
            log.warning("analytics Cloudflare %s gagal: %s", z["name"], e)
            z["error"] = _err(e)
        else:
            z["total"], z["top"] = total, top[:10]
            got = dict(top)
            for h in zhosts:  # di luar daftar teratas berarti 0, kecuali daftarnya terpotong
                counts[h] = got.get(h, 0 if len(top) < limit else None)
        zones.append(z)
    return {"zones": zones, "hosts": counts, "total": sum(z["total"] for z in zones)}


def _hostnames(db: Session) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"pihole": [], "cloudflare": []}
    for prov, name in db.execute(select(DnsRecord.provider, DnsRecord.name).distinct().order_by(DnsRecord.name)):
        if prov in out and name not in out[prov]:
            out[prov].append(name)
    out["pihole"] = out["pihole"][:MAX_HOSTS]
    return out


def collect(db: Session, s: Settings, refresh: bool = False) -> dict:
    """{"at", "hosts", "pihole", "cloudflare"}; provider yang belum diatur bernilai None, yang gagal {"error": ...}."""
    global _cache
    hosts = _hostnames(db)
    pihole_on = bool(s.pihole_url and s.pihole_password)
    key = (pihole_on, s.pihole_url, bool(s.cloudflare_api_token), tuple(hosts["pihole"]), tuple(hosts["cloudflare"]))
    with _lock:
        if not refresh and _cache and _cache[1] == key and time.monotonic() - _cache[0] < CACHE_SECONDS:
            return _cache[2]
        now = time.time()

        def run(name: str, make, fn):
            provider = make()
            try:
                return fn(provider, hosts[name], now)
            except Exception as e:  # noqa: BLE001 - tampilkan alasannya di halaman
                log.warning("statistik %s gagal: %s", name, e)
                return {"error": _err(e)}
            finally:
                provider.close()

        jobs = {}
        with ThreadPoolExecutor(max_workers=2) as pool:
            if pihole_on:
                jobs["pihole"] = pool.submit(run, "pihole", lambda: PiholeProvider(
                    s.pihole_url, s.pihole_password, verify_tls=s.pihole_verify_tls), pihole_traffic)
            if s.cloudflare_api_token:
                jobs["cloudflare"] = pool.submit(run, "cloudflare", lambda: CloudflareProvider(
                    s.cloudflare_api_token), cloudflare_traffic)
            res = {name: (jobs[name].result() if name in jobs else None) for name in ("pihole", "cloudflare")}
        res["at"] = datetime.now(timezone.utc).replace(tzinfo=None)
        res["hosts"] = sorted(set(hosts["pihole"]) | set(hosts["cloudflare"]))
        _cache = (time.monotonic(), key, res)
        return res


# ---------- log harian ----------
LOG_EVERY = 3600       # hari ini diperbarui tiap jam
CF_LAG = 3600          # analytics Cloudflare bisa terlambat; hari dianggap selesai 1 jam setelah lewat
PIHOLE_LAG = 120       # Pi-hole menulis ke disk tiap menit
_cf_skip: tuple[date, float] | None = None  # hari ini dan sebelumnya ditolak Cloudflare (di luar retensi), diingat 24 jam


def _tz(s: Settings) -> timezone:
    return timezone(timedelta(hours=s.traffic_utc_offset))


def _bounds(d: date, tz: timezone) -> tuple[float, float]:
    start = datetime(d.year, d.month, d.day, tzinfo=tz).timestamp()
    return start, start + 86400


def _days(s: Settings, now: float) -> list[date]:
    """Hari yang disimpan, terbaru dulu."""
    today = datetime.fromtimestamp(now, _tz(s)).date()
    return [today - timedelta(days=i) for i in range(max(1, s.traffic_keep_days))]


def _put(db: Session, have: dict, d: date, provider: str, name: str, count: int, complete: bool) -> None:
    row = have.get((d, provider, name))
    if row is None:
        row = have[(d, provider, name)] = DnsTrafficDay(day=d, provider=provider, name=name)
        db.add(row)
    row.count, row.complete = count, complete


def _log_pihole(db: Session, p: PiholeProvider, s: Settings, have: dict, names: list[str], now: float) -> int:
    done = 0
    for i, d in enumerate(_days(s, now)):
        missing = [n for n in names if not getattr(have.get((d, "pihole", n)), "complete", False)]
        if not missing:
            continue
        start, end = _bounds(d, _tz(s))
        total = p.disk_total(start, end)
        if total == 0 and i > 0:
            break  # jaringan yang dipakai tidak pernah sepi sehari penuh: Pi-hole belum punya data sejauh ini
        complete = end + PIHOLE_LAG <= now
        for n in missing:
            _put(db, have, d, "pihole", n, total if n == "" else p.query_count(n, start, end, disk=True), complete)
        db.commit()
        done += 1
    return done


def _log_cloudflare(db: Session, p: CloudflareProvider, s: Settings, have: dict, hosts: list[str], now: float) -> int:
    global _cf_skip
    names = [""] + hosts
    zones: dict[str, list[str]] = {}
    for h in hosts:
        if zid := p.zone_for(h):
            zones.setdefault(zid, []).append(h)
    if not zones:
        return 0
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    days = _days(s, now)
    done = 0
    for d in days:
        if _cf_skip and d <= _cf_skip[0] and now - _cf_skip[1] < 86400:
            break
        if all(getattr(have.get((d, "cloudflare", n)), "complete", False) for n in names):
            continue
        start, end = _bounds(d, _tz(s))
        total, counts, cut = 0, {}, False
        try:
            for zid in zones:
                t, top = p.dns_analytics(zid, iso(start), iso(min(end, now)))
                total += t
                counts.update(top)
                cut = cut or len(top) >= 1000
        except CloudflareError as e:
            if d != days[0]:  # hari lama ditolak: biasanya di luar masa simpan paket Cloudflare
                _cf_skip = (d, now)
                log.info("trafik Cloudflare %s dan sebelumnya tidak tersedia: %s", d, e)
                break
            raise
        complete = end + CF_LAG <= now
        _put(db, have, d, "cloudflare", "", total, complete)
        for h in hosts:
            if h in counts or not cut:
                _put(db, have, d, "cloudflare", h, counts.get(h, 0), complete)
        db.commit()
        done += 1
    return done


def log_days(db: Session, s: Settings, pihole: PiholeProvider | None, cloudflare: CloudflareProvider | None,
             now: float | None = None) -> dict[str, str]:
    """Isi hari yang belum lengkap, hari ini selalu diperbarui. Return {penyedia: error}."""
    now = time.time() if now is None else now
    days = _days(s, now)
    db.execute(delete(DnsTrafficDay).where(DnsTrafficDay.day < days[-1]))
    db.commit()
    hosts = _hostnames(db)
    have = {(r.day, r.provider, r.name): r for r in db.scalars(select(DnsTrafficDay))}
    errors = {}
    for name, provider, fn, names in (("pihole", pihole, _log_pihole, [""] + hosts["pihole"]),
                                      ("cloudflare", cloudflare, _log_cloudflare, hosts["cloudflare"])):
        if provider is None:
            continue
        try:
            fn(db, provider, s, have, names, now)
        except Exception as e:  # noqa: BLE001 - dicoba lagi pada putaran berikutnya
            db.rollback()
            have = {(r.day, r.provider, r.name): r for r in db.scalars(select(DnsTrafficDay))}
            log.warning("log trafik %s gagal: %s", name, e)
            errors[name] = _err(e)
    return errors


def daily(db: Session, s: Settings, name: str = "", now: float | None = None) -> dict[str, list[dict]]:
    """{penyedia: [{"day", "count" (None = tidak ada data), "complete"}]} dari yang terlama sampai hari ini."""
    days = list(reversed(_days(s, time.time() if now is None else now)))
    rows = db.scalars(select(DnsTrafficDay).where(DnsTrafficDay.name == name, DnsTrafficDay.day >= days[0]))
    got = {(r.provider, r.day): r for r in rows}
    out = {}
    for provider in ("pihole", "cloudflare"):
        out[provider] = [{"day": d, "count": got[(provider, d)].count if (provider, d) in got else None,
                          "complete": got[(provider, d)].complete if (provider, d) in got else True} for d in days]
    return out


class TrafficLogger(threading.Thread):
    """Mencatat trafik harian tiap jam. Hari yang sudah lengkap tidak ditanyakan lagi."""

    def __init__(self, session_factory: Callable[[], Session], settings: Settings):
        super().__init__(daemon=True, name="dns-traffic")
        self.session_factory, self.s = session_factory, settings
        self._halt = threading.Event()

    def run_once(self) -> None:
        s = self.s
        pihole = PiholeProvider(s.pihole_url, s.pihole_password, verify_tls=s.pihole_verify_tls) \
            if s.pihole_url and s.pihole_password else None
        cloudflare = CloudflareProvider(s.cloudflare_api_token) if s.cloudflare_api_token else None
        try:
            with self.session_factory() as db:
                log_days(db, s, pihole, cloudflare)
        finally:
            for p in (pihole, cloudflare):
                if p:
                    p.close()

    def run(self) -> None:
        self._halt.wait(30)  # beri waktu server selesai start
        while not self._halt.is_set():
            try:
                self.run_once()
            except Exception as e:  # noqa: BLE001 - database sibuk dan sejenisnya
                log.warning("log trafik DNS: %s", type(e).__name__)
            self._halt.wait(LOG_EVERY)

    def stop(self) -> None:
        self._halt.set()
