"""Trafik DNS 24 jam terakhir: query ke Pi-hole (lokal) dan ke nameserver Cloudflare (publik).

Hanya dibaca saat halaman dibuka, tidak disimpan di database. Hasilnya diingat sebentar supaya
membuka halaman berkali-kali tidak membebani Pi-hole dan kuota API Cloudflare.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..models import DnsRecord
from .cloudflare import CloudflareProvider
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
