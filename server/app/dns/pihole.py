"""Provider Pi-hole v6 (REST API baru: /api/auth, /api/config/dns/hosts).

Record disimpan sebagai "Local DNS records" (dns.hosts) berformat "IP hostname".
Bisa pakai password web admin atau "app password" (Settings > Web interface / API).
"""
from __future__ import annotations

import logging
from urllib.parse import quote

import httpx

from .base import DesiredRecord, ProviderRecord

log = logging.getLogger(__name__)


class PiholeError(RuntimeError):
    pass


class PiholeProvider:
    name = "pihole"

    def __init__(self, url: str, password: str, verify_tls: bool = True, client: httpx.Client | None = None):
        self.password = password
        self.http = client or httpx.Client(base_url=url.rstrip("/"), timeout=15, verify=verify_tls)
        self._sid: str | None = None
        self._hosts: list[str] | None = None

    # ---------- session ----------
    def _login(self) -> None:
        r = self.http.post("/api/auth", json={"password": self.password})
        data = r.json() if r.content else {}
        sess = data.get("session") or {}
        if r.status_code != 200 or not sess.get("valid"):
            raise PiholeError(f"login Pi-hole gagal: HTTP {r.status_code} {data.get('error') or sess.get('message')}")
        self._sid = sess.get("sid")  # None bila Pi-hole tanpa password

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        if self._sid is None:
            self._login()
        headers = {"X-FTL-SID": self._sid} if self._sid else {}
        r = self.http.request(method, path, headers=headers, **kw)
        if r.status_code == 401:  # session kedaluwarsa -> login ulang sekali
            self._login()
            headers = {"X-FTL-SID": self._sid} if self._sid else {}
            r = self.http.request(method, path, headers=headers, **kw)
        if r.status_code >= 400:
            raise PiholeError(f"{method} {path}: HTTP {r.status_code} {r.text[:200]}")
        return r

    def _all_hosts(self) -> list[str]:
        if self._hosts is None:
            data = self._req("GET", "/api/config/dns/hosts").json()
            self._hosts = list(data.get("config", {}).get("dns", {}).get("hosts", []))
        return self._hosts

    @staticmethod
    def _entry(ip: str, host: str) -> str:
        return f"{ip} {host}"

    # ---------- DnsProvider ----------
    def supports(self, hostname: str) -> bool:
        return True

    def get(self, hostname: str, rtype: str) -> list[ProviderRecord]:
        out = []
        for line in self._all_hosts():
            parts = line.split()
            if len(parts) >= 2 and hostname.lower() in (p.lower() for p in parts[1:]):
                out.append(ProviderRecord(name=hostname, content=parts[0], type="A", external_id=line))
        return out

    def create(self, rec: DesiredRecord) -> str:
        entry = self._entry(rec.content, rec.name)
        self._req("PUT", "/api/config/dns/hosts/" + quote(entry, safe=""))
        self._all_hosts().append(entry)
        return entry

    def update(self, existing: ProviderRecord, rec: DesiredRecord) -> str:
        self.delete(existing)
        return self.create(rec)

    def delete(self, existing: ProviderRecord) -> None:
        entry = existing.external_id or self._entry(existing.content, existing.name)
        self._req("DELETE", "/api/config/dns/hosts/" + quote(entry, safe=""))
        if self._hosts is not None and entry in self._hosts:
            self._hosts.remove(entry)

    # ---------- statistik (jendela 24 jam milik FTL) ----------
    def stats(self, top: int = 10) -> dict:
        """Ringkasan, domain dan klien teratas. Butuh password yang boleh membaca statistik."""
        return {
            "summary": self._req("GET", "/api/stats/summary").json(),
            "domains": self._req("GET", "/api/stats/top_domains", params={"count": top}).json().get("domains", []),
            "blocked": self._req("GET", "/api/stats/top_domains", params={"count": top, "blocked": "true"}).json().get("domains", []),
            "clients": self._req("GET", "/api/stats/top_clients", params={"count": top}).json().get("clients", []),
        }

    def query_count(self, domain: str, since: float, until: float | None = None, disk: bool = False) -> int:
        """Jumlah query untuk satu nama persis. disk=True membaca database jangka panjang (bawaan 91 hari)."""
        params = {"domain": domain, "from": int(since), "length": 1}
        if until is not None:
            params["until"] = int(until)
        if disk:
            params["disk"] = "true"
        return int(self._req("GET", "/api/queries", params=params).json().get("recordsFiltered") or 0)

    def disk_total(self, since: float, until: float) -> int:
        """Semua query dalam rentang waktu, dari database jangka panjang."""
        data = self._req("GET", "/api/stats/database/summary", params={"from": int(since), "until": int(until)}).json()
        return int(data.get("sum_queries") or 0)

    def close(self) -> None:
        try:
            if self._sid:
                self.http.delete("/api/auth", headers={"X-FTL-SID": self._sid})
        except httpx.HTTPError:
            pass
        finally:
            self.http.close()
