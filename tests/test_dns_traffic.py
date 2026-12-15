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


# ---------- log harian ----------
from datetime import date, datetime, timedelta, timezone  # noqa: E402

from app.models import DnsTrafficDay  # noqa: E402
from app.web import chart  # noqa: E402

WIB = timezone(timedelta(hours=7))
NOW = datetime(2026, 12, 15, 10, 0, tzinfo=WIB).timestamp()  # 15 Des, jam 10 WIB


class FakePihole:
    """Pi-hole dengan data sejak 13 Des: 1.000 query per hari, 100 di antaranya untuk app.rs.local."""

    def __init__(self):
        self.calls = []

    def disk_total(self, since, until):
        self.calls.append(("total", since))
        return 1000 if since >= datetime(2026, 12, 13, tzinfo=WIB).timestamp() else 0

    def query_count(self, domain, since, until=None, disk=False):
        assert disk and until - since == 86400
        self.calls.append((domain, since))
        return 100 if domain == "app.rs.local" else 0


def _rows(db):
    return {(r.day, r.provider, r.name): (r.count, r.complete) for r in db.query(DnsTrafficDay)}


def test_log_pihole_backfills_then_only_today(db):
    db.add(DnsRecord(provider="pihole", name="app.rs.local", type="A", content="10.0.0.11"))
    db.commit()
    s, pi = Settings(traffic_keep_days=92), FakePihole()
    assert traffic.log_days(db, s, pi, None, now=NOW) == {}
    rows = _rows(db)
    assert rows[(date(2026, 12, 15), "pihole", "")] == (1000, False)  # hari ini masih berjalan
    assert rows[(date(2026, 12, 13), "pihole", "app.rs.local")] == (100, True)
    assert (date(2026, 12, 12), "pihole", "") not in rows  # sebelum Pi-hole punya data: berhenti, tidak disimpan 0
    # 14 Des dihitung dari 00.00 WIB, bukan UTC
    assert ("total", datetime(2026, 12, 14, tzinfo=WIB).timestamp()) in pi.calls

    pi.calls.clear()
    traffic.log_days(db, s, pi, None, now=NOW + 3600)
    assert {c[1] for c in pi.calls} <= {datetime(2026, 12, 15, tzinfo=WIB).timestamp(),
                                        datetime(2026, 12, 12, tzinfo=WIB).timestamp()}  # hari lengkap tidak ditanya lagi


def test_log_drops_days_older_than_keep(db):
    db.add(DnsTrafficDay(day=date(2026, 9, 1), provider="pihole", name="", count=5, complete=True))
    db.commit()
    traffic.log_days(db, Settings(traffic_keep_days=92), FakePihole(), None, now=NOW)
    assert (date(2026, 9, 1), "pihole", "") not in _rows(db)


def test_log_cloudflare_stops_at_retention(db, monkeypatch):
    monkeypatch.setattr(traffic, "_cf_skip", None)
    db.add(DnsRecord(provider="cloudflare", name="antrian.rsud.go.id", type="A", content="203.0.113.5"))
    db.commit()
    asked = []

    def handler(req):
        path = req.url.path.removeprefix("/client/v4")
        if path == "/zones":
            return httpx.Response(200, json={"success": True, "result": [{"name": "rsud.go.id", "id": "Z1"}], "result_info": {}})
        v = json.loads(req.content)["variables"]
        asked.append(v["since"])
        if v["since"] < "2026-12-11T17":
            return httpx.Response(200, json={"data": None, "errors": [{"message": "cannot request data older than 3 days"}]})
        return httpx.Response(200, json={"data": {"viewer": {"zones": [{"total": [{"count": 50}],
                                         "names": [{"count": 40, "dimensions": {"queryName": "antrian.rsud.go.id"}}]}]}}})

    cf = CloudflareProvider("T", client=httpx.Client(base_url="https://api.cloudflare.com/client/v4", transport=httpx.MockTransport(handler)))
    assert traffic.log_days(db, Settings(traffic_keep_days=92), None, cf, now=NOW) == {}
    rows = _rows(db)
    assert rows[(date(2026, 12, 12), "cloudflare", "antrian.rsud.go.id")] == (40, True)
    assert rows[(date(2026, 12, 15), "cloudflare", "")] == (50, False)
    assert asked[0] == "2026-12-14T17:00:00Z" and asked[-1] == "2026-12-10T17:00:00Z"  # 15 Des WIB, lalu mundur
    asked.clear()
    traffic.log_days(db, Settings(traffic_keep_days=92), None, cf, now=NOW + 3600)
    assert asked == ["2026-12-14T17:00:00Z"]  # hanya hari ini; hari di luar retensi tidak dicoba lagi


def test_chart_geometry():
    pts = [{"day": date(2026, 11, 29) + timedelta(days=i), "count": c, "complete": i < 3}
           for i, c in enumerate([None, 0, 1500, 900])]
    c = chart.bars(pts)
    assert c["total"] == 2400 and c["days"] == 2 and c["avg"] == 750 and c["peak_label"] == "1 Des"
    assert [t["label"] for t in c["yticks"]] == ["0", "500", "1 rb", "1,5 rb"]
    assert c["bars"][0]["missing"] and not c["bars"][1]["path"] and c["bars"][3]["partial"]
    assert c["bars"][3]["label"] == "2 Des 2026: 900 query (hari ini, masih bertambah)"
    assert [t["label"] for t in c["xticks"]] == ["1 Des"]
    assert chart.singkat(3_400_000) == "3,4 jt"


def test_traffic_page_daily_chart_and_host_filter(client, db, monkeypatch):
    _records(db)
    today = datetime.now(WIB).date()
    db.add_all([DnsTrafficDay(day=today - timedelta(days=1), provider="pihole", name="", count=8000, complete=True),
                DnsTrafficDay(day=today, provider="pihole", name="", count=2000, complete=False),
                DnsTrafficDay(day=today - timedelta(days=1), provider="pihole", name="app.rs.local", count=321, complete=True)])
    db.commit()
    monkeypatch.setattr(get_settings(), "pihole_url", "http://pi")
    monkeypatch.setattr(get_settings(), "pihole_password", "pw")
    monkeypatch.setattr(traffic, "PiholeProvider", lambda *a, **k: make_pihole())
    page = client.get("/ui/dns/traffic").text
    assert "Harian, 92 hari terakhir" in page and "<svg" in page and "10.000</b> query" in page
    assert "(hari ini, masih bertambah)" in page and "00.00 UTC+7" in page
    page = client.get("/ui/dns/traffic?host=app.rs.local").text
    assert "Query app.rs.local ke Pi-hole." in page and "321" in page
    assert "Semua query yang masuk" not in client.get("/ui/dns/traffic?host=bukan-milik-kita.com").text.split("Harian")[0]
