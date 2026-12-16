"""Provider Cloudflare DNS (API v4, API Token dengan izin Zone:Read + DNS:Edit)."""
from __future__ import annotations

import logging
import time

import httpx

from .base import DesiredRecord, ProviderRecord

log = logging.getLogger(__name__)

API = "https://api.cloudflare.com/client/v4"
COMMENT = "managed-by=control-plane"


class CloudflareError(RuntimeError):
    pass


class CloudflareProvider:
    name = "cloudflare"

    def __init__(self, token: str, ttl: int = 1, client: httpx.Client | None = None):
        self.ttl = ttl
        self.http = client or httpx.Client(base_url=API, timeout=20)
        self.http.headers["Authorization"] = f"Bearer {token}"
        self._zones: dict[str, str] | None = None
        self._zones_at = 0.0

    # ---------- helpers ----------
    def _req(self, method: str, url: str, **kw) -> dict:
        r = self.http.request(method, url, **kw)
        try:
            data = r.json()
        except ValueError:
            raise CloudflareError(f"{method} {url}: HTTP {r.status_code}") from None
        if not data.get("success", False):
            raise CloudflareError(f"{method} {url}: {data.get('errors')}")
        return data

    def zones(self) -> dict[str, str]:
        """{zone_name: zone_id}, di-cache 5 menit."""
        if self._zones is None or time.time() - self._zones_at > 300:
            zones: dict[str, str] = {}
            page = 1
            while True:
                data = self._req("GET", "/zones", params={"per_page": 50, "page": page})
                for z in data["result"]:
                    zones[z["name"].lower()] = z["id"]
                info = data.get("result_info") or {}
                if page >= info.get("total_pages", 1):
                    break
                page += 1
            self._zones, self._zones_at = zones, time.time()
        return self._zones

    def zone_for(self, hostname: str) -> str | None:
        """Zone paling spesifik yang cocok (sub.rs.example.id -> rs.example.id / example.id)."""
        hostname = hostname.lower().rstrip(".")
        best = None
        for zname, zid in self.zones().items():
            if (hostname == zname or hostname.endswith("." + zname)) and (best is None or len(zname) > len(best[0])):
                best = (zname, zid)
        return best[1] if best else None

    # ---------- DnsProvider ----------
    def supports(self, hostname: str) -> bool:
        return self.zone_for(hostname) is not None

    def get(self, hostname: str, rtype: str) -> list[ProviderRecord]:
        zid = self.zone_for(hostname)
        if not zid:
            return []
        data = self._req("GET", f"/zones/{zid}/dns_records", params={"name": hostname, "type": rtype})
        return [
            ProviderRecord(name=r["name"], content=r["content"], type=r["type"],
                           proxied=bool(r.get("proxied")), external_id=r["id"])
            for r in data["result"]
        ]

    def _body(self, rec: DesiredRecord) -> dict:
        return {"type": rec.type, "name": rec.name, "content": rec.content,
                "ttl": self.ttl, "proxied": rec.proxied, "comment": COMMENT}

    def create(self, rec: DesiredRecord) -> str:
        zid = self.zone_for(rec.name)
        data = self._req("POST", f"/zones/{zid}/dns_records", json=self._body(rec))
        return data["result"]["id"]

    def update(self, existing: ProviderRecord, rec: DesiredRecord) -> str:
        zid = self.zone_for(rec.name)
        data = self._req("PUT", f"/zones/{zid}/dns_records/{existing.external_id}", json=self._body(rec))
        return data["result"]["id"]

    def delete(self, existing: ProviderRecord) -> None:
        zid = self.zone_for(existing.name)
        if zid and existing.external_id:
            self._req("DELETE", f"/zones/{zid}/dns_records/{existing.external_id}")

    # ---------- challenge sertifikat (DNS-01) ----------
    def create_txt(self, name: str, value: str) -> str:
        zid = self.zone_for(name)
        if not zid:
            raise CloudflareError(f"token Cloudflare tidak bisa mengelola domain {name.removeprefix('_acme-challenge.')}")
        data = self._req("POST", f"/zones/{zid}/dns_records", json={
            "type": "TXT", "name": name, "content": f'"{value}"', "ttl": 60, "comment": COMMENT})
        return data["result"]["id"]

    def delete_txt(self, name: str, record_id: str) -> None:
        self._req("DELETE", f"/zones/{self.zone_for(name)}/dns_records/{record_id}")

    # ---------- statistik (GraphQL Analytics, butuh izin Zone > Analytics: Read) ----------
    def dns_analytics(self, zone_id: str, since: str, until: str, limit: int = 1000) -> tuple[int, list[tuple[str, int]]]:
        """(total query, [(nama, jumlah)] terbanyak dulu) untuk satu zone dalam rentang waktu ISO-8601."""
        query = """query($zone: string!, $since: Time!, $until: Time!) { viewer { zones(filter: {zoneTag: $zone}) {
  total: dnsAnalyticsAdaptiveGroups(limit: 1, filter: {datetime_geq: $since, datetime_lt: $until}) { count }
  names: dnsAnalyticsAdaptiveGroups(limit: %d, filter: {datetime_geq: $since, datetime_lt: $until}, orderBy: [count_DESC]) {
    count dimensions { queryName } } } } }""" % limit
        r = self.http.post("/graphql", json={"query": query, "variables": {
            "zone": zone_id, "since": since, "until": until}})
        try:
            data = r.json()
        except ValueError:
            raise CloudflareError(f"GraphQL: HTTP {r.status_code}") from None
        if data.get("errors"):
            raise CloudflareError("; ".join(str(e.get("message", e)) for e in data["errors"])[:300])
        zones = ((data.get("data") or {}).get("viewer") or {}).get("zones") or []
        if not zones:
            return 0, []
        total = sum(int(g["count"]) for g in zones[0].get("total") or [])
        names = [(g["dimensions"]["queryName"].lower().rstrip("."), int(g["count"])) for g in zones[0].get("names") or []]
        return total, names

    def close(self) -> None:
        self.http.close()


_checked: tuple[str, float, list[str]] = ("", 0.0, [])


def token_zones(token: str) -> list[str]:
    """Domain yang bisa dikelola token. Hasilnya diingat 5 menit; kegagalan tidak diingat."""
    global _checked
    if _checked[0] != token or time.time() - _checked[1] > 300:
        provider = CloudflareProvider(token, client=httpx.Client(base_url=API, timeout=5))
        try:
            _checked = (token, time.time(), sorted(provider.zones()))
        finally:
            provider.close()
    return _checked[2]


_perms: tuple[tuple[str, str], float, list[dict]] = (("", ""), 0.0, [])
_NONE_ID = "0" * 32  # id record/tunnel yang tidak ada: izin tulis dicoba tanpa mengubah apa pun
_NONE_TUNNEL = "00000000-0000-0000-0000-000000000000"


def _denied(r: httpx.Response) -> str:
    """Pesan bila Cloudflare menolak karena izin token kurang, kosong bila izinnya ada."""
    try:
        data = r.json()
    except ValueError:
        data = {}
    errors = [e for e in data.get("errors") or [] if isinstance(e, dict)]
    if r.status_code in (401, 403) or any(e.get("code") in (9109, 10000) for e in errors):
        return "; ".join(str(e.get("message", "")) for e in errors) or f"HTTP {r.status_code}"
    return ""


def check_permissions(token: str, account_id: str = "", client: httpx.Client | None = None) -> list[dict]:
    """Izin token yang dipakai control-plane: [{name, ok, why, detail, optional}]. ok None = tidak bisa diperiksa.

    Izin tulis dicoba ke record dan tunnel yang tidak ada, jadi tidak ada yang berubah di Cloudflare.
    Hasilnya diingat 5 menit; kegagalan jaringan tidak diingat.
    """
    global _perms
    key = (token, account_id)
    if _perms[0] == key and time.time() - _perms[1] < 300:
        return _perms[2]
    p = CloudflareProvider(token, client=client or httpx.Client(base_url=API, timeout=8))
    http = p.http
    out: list[dict] = []

    def add(name: str, why: str, ok: bool | None, detail: str = "") -> None:
        out.append({"name": name, "why": why, "ok": ok, "detail": detail, "optional": "boleh tidak ada" in why})

    try:
        try:
            zones = p.zones()
        except CloudflareError as e:
            zones = {}
            add("Zone > Zone > Read", "Melihat domain", False, str(e)[:200])
        else:
            add("Zone > Zone > Read", "Melihat domain", bool(zones),
                ", ".join(sorted(zones)) if zones else "Tidak ada domain yang bisa dibuka token ini")

        no_read, no_edit, no_stats = [], [], []
        until = time.strftime("%Y-%m-%dT%H:00:00Z", time.gmtime())
        since = time.strftime("%Y-%m-%dT%H:00:00Z", time.gmtime(time.time() - 3600))
        for name, zid in sorted(zones.items()):
            if _denied(http.get(f"/zones/{zid}/dns_records", params={"per_page": 1})):
                no_read.append(name)
            if _denied(http.put(f"/zones/{zid}/dns_records/{_NONE_ID}", json={
                    "type": "TXT", "name": f"cp-check.{name}", "content": "control-plane", "ttl": 60})):
                no_edit.append(name)
            try:
                p.dns_analytics(zid, since, until, limit=1)
            except CloudflareError as e:
                no_stats.append(f"{name} ({str(e)[:80]})")
        if zones:
            missing = sorted({*no_read, *no_edit})
            add("Zone > DNS > Edit", "Record DNS dan sertifikat Let's Encrypt", not missing,
                f"Kurang untuk {', '.join(missing)}" if missing else "Semua domain")
            add("Zone > Analytics > Read", "Menu Trafik (boleh tidak ada)", not no_stats,
                f"Kurang untuk {', '.join(no_stats)}" if no_stats else "Semua domain")

        why = "Cloudflare Tunnel (boleh tidak ada bila tidak dipakai)"
        account = account_id
        if not account:
            r = http.get("/accounts", params={"per_page": 50})
            accounts = (r.json().get("result") or []) if r.status_code == 200 else []
            if len(accounts) == 1:
                account = accounts[0]["id"]
            elif accounts:
                add("Account > Cloudflare Tunnel > Edit", why, None,
                    f"Token bisa membuka {len(accounts)} akun. Isi CP_CLOUDFLARE_ACCOUNT_ID supaya bisa diperiksa")
            else:
                add("Account > Cloudflare Tunnel > Edit", why, False, "Token tidak bisa membuka akun mana pun")
        if account:
            msg = _denied(http.put(f"/accounts/{account}/cfd_tunnel/{_NONE_TUNNEL}/configurations",
                                   json={"config": {"ingress": [{"service": "http_status:404"}]}}))
            add("Account > Cloudflare Tunnel > Edit", why, not msg, msg[:200])
    finally:
        p.close()
    _perms = (key, time.time(), out)
    return out
