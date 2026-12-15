import json

import httpx
import pytest

from app.config import Settings, get_settings
from app.dns import traffic
from app.dns.cloudflare import CloudflareProvider
from app.dns.pihole import PiholeProvider
from app.models import DnsRecord


@pytest.fixture(autouse=True)
def no_cache():
    traffic._cache = None
    yield
    traffic._cache = None


def pihole_handler(req: httpx.Request):
    if req.url.path == "/api/auth":
        return httpx.Response(200, json={"session": {"valid": True, "sid": "S"}})
    p = req.url.params
    if req.url.path == "/api/stats/summary":
        return httpx.Response(200, json={"queries": {"total": 12345, "blocked": 345, "percent_blocked": 2.79, "cached": 6000,
                                                     "forwarded": 6000, "unique_domains": 400}, "clients": {"active": 17}})
    if req.url.path == "/api/stats/top_domains":
        if p.get("blocked") == "true":
            return httpx.Response(200, json={"domains": [{"domain": "ads.example", "count": 300}]})
        return httpx.Response(200, json={"domains": [{"domain": "app.rs.local", "count": 900}]})
    if req.url.path == "/api/stats/top_clients":
        return httpx.Response(200, json={"clients": [{"name": "pc-loket", "ip": "10.0.0.50", "count": 800}]})
    if req.url.path == "/api/queries":
        assert int(p["from"]) > 0 and p["length"] == "1"
        return httpx.Response(200, json={"queries": [], "recordsFiltered": {"app.rs.local": 900}.get(p["domain"], 0)})
    return httpx.Response(404)


def cf_handler(seen=None, errors=None):
    def handler(req: httpx.Request):
        path = req.url.path.removeprefix("/client/v4")
        if path == "/zones":
            return httpx.Response(200, json={"success": True, "result": [{"name": "rsud.go.id", "id": "Z1"}],
                                             "result_info": {"total_pages": 1}})
        if path == "/graphql":
            body = json.loads(req.content)
            if seen is not None:
                seen.append(body)
            if errors:
                return httpx.Response(200, json={"data": None, "errors": [{"message": errors}]})
            return httpx.Response(200, json={"data": {"viewer": {"zones": [{
                "total": [{"count": 5000}],
                "names": [{"count": 4200, "dimensions": {"queryName": "antrian.rsud.go.id"}},
                          {"count": 800, "dimensions": {"queryName": "www.rsud.go.id"}}]}]}}, "errors": None})
        return httpx.Response(404, json={"success": False})
    return handler


def make_pihole():
    return PiholeProvider("http://pi", "pw", client=httpx.Client(base_url="http://pi", transport=httpx.MockTransport(pihole_handler)))


def make_cf(**kw):
    return CloudflareProvider("T", client=httpx.Client(base_url="https://api.cloudflare.com/client/v4",
                                                       transport=httpx.MockTransport(cf_handler(**kw))))


def test_pihole_traffic():
    t = traffic.pihole_traffic(make_pihole(), ["app.rs.local", "lain.rs.local"], 1_800_000_000)
    assert t["total"] == 12345 and t["clients"] == 17 and t["blocked"] == 345
    assert t["hosts"] == {"app.rs.local": 900, "lain.rs.local": 0}
    assert t["top_clients"] == [("pc-loket", "10.0.0.50", 800)] and t["top_blocked"] == [("ads.example", 300)]


def test_cloudflare_traffic_per_zone():
    seen = []
    t = traffic.cloudflare_traffic(make_cf(seen=seen), ["antrian.rsud.go.id", "baru.rsud.go.id", "lain.example"], 1_800_000_000)
    assert t["total"] == 5000 and [z["name"] for z in t["zones"]] == ["rsud.go.id"]
    assert t["hosts"] == {"antrian.rsud.go.id": 4200, "baru.rsud.go.id": 0}  # zone lain tidak dikelola token
    v = seen[0]["variables"]
    assert v["zone"] == "Z1" and v["since"] == "2027-01-14T08:00:00Z" and v["until"] == "2027-01-15T08:00:00Z"


def test_cloudflare_list_cut_off_is_unknown_not_zero():
    t = traffic.cloudflare_traffic(make_cf(), ["baru.rsud.go.id"], 1_800_000_000, limit=2)
    assert t["hosts"] == {"baru.rsud.go.id": None}


def test_cloudflare_missing_permission_is_shown_per_zone():
    t = traffic.cloudflare_traffic(make_cf(errors="not authorized for that account"), ["antrian.rsud.go.id"], 1_800_000_000)
    assert t["zones"][0]["error"] == "not authorized for that account" and t["hosts"] == {}


def _records(db):
    db.add_all([DnsRecord(provider="pihole", name="app.rs.local", type="A", content="10.0.0.11"),
                DnsRecord(provider="cloudflare", name="antrian.rsud.go.id", type="A", content="203.0.113.5"),
                DnsRecord(provider="pihole", name="antrian.rsud.go.id", type="A", content="10.0.0.11")])
    db.commit()


def test_traffic_page_local_and_public(client, db, monkeypatch):
    _records(db)
    monkeypatch.setattr(get_settings(), "pihole_url", "http://pi")
    monkeypatch.setattr(get_settings(), "pihole_password", "pw")
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "T")
    monkeypatch.setattr(traffic, "PiholeProvider", lambda *a, **k: make_pihole())
    monkeypatch.setattr(traffic, "CloudflareProvider", lambda *a, **k: make_cf())
    page = client.get("/ui/dns/traffic").text
    assert "12.345" in page and "17 klien aktif" in page and "5.000" in page and "4.200" in page
    assert page.index("antrian.rsud.go.id") < page.index("app.rs.local")  # yang paling ramai di atas
    assert "pc-loket" in page and "Zone rsud.go.id" in page
    assert 'href="/ui/dns/traffic"' in client.get("/ui/dns").text


def test_traffic_page_cached_and_refresh(client, db, monkeypatch):
    _records(db)
    calls = []
    monkeypatch.setattr(get_settings(), "pihole_url", "http://pi")
    monkeypatch.setattr(get_settings(), "pihole_password", "pw")
    monkeypatch.setattr(traffic, "PiholeProvider", lambda *a, **k: calls.append(1) or make_pihole())
    client.get("/ui/dns/traffic")
    client.get("/ui/dns/traffic")
    assert len(calls) == 1
    r = client.get("/ui/dns/traffic?refresh=1", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/ui/dns/traffic" and len(calls) == 2


def test_traffic_page_errors_and_unconfigured(client, db, monkeypatch):
    assert "belum diatur" in client.get("/ui/dns/traffic").text
    _records(db)
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "T")
    monkeypatch.setattr(traffic, "CloudflareProvider", lambda *a, **k: make_cf(errors="not authorized"))
    page = client.get("/ui/dns/traffic").text
    assert "Trafik zone rsud.go.id tidak terbaca" in page and "Analytics, Read" in page


def test_collect_survives_provider_crash(db, monkeypatch):
    def boom(*a, **k):
        p = make_pihole()
        p.stats = lambda: (_ for _ in ()).throw(httpx.ConnectError("timeout"))
        return p
    monkeypatch.setattr(traffic, "PiholeProvider", boom)
    t = traffic.collect(db, Settings(pihole_url="http://pi", pihole_password="pw", cloudflare_api_token=""))
    assert t["pihole"] == {"error": "timeout"} and t["cloudflare"] is None
