from datetime import timedelta

import httpx
from sqlalchemy import select

from app.config import Settings
from app.dns.base import DesiredRecord, ProviderRecord
from app.dns.cloudflare import CloudflareProvider
from app.dns.pihole import PiholeProvider
from app.dns import sync as dns_sync
from app.dns.sync import prune_audit, run_sync
from app.models import AuditLog, DnsRecord, Route, utcnow
from conftest import ADMIN, container, register, report


class FakeProvider:
    def __init__(self, name, zone=None):
        self.name, self.zone = name, zone
        self.records: dict[str, ProviderRecord] = {}
        self.n = 0

    def supports(self, h):
        return self.zone is None or h.endswith(self.zone)

    def get(self, h, t):
        return [r for r in self.records.values() if r.name == h and r.type == t]

    def create(self, rec: DesiredRecord):
        self.n += 1
        rid = f"id{self.n}"
        self.records[rid] = ProviderRecord(rec.name, rec.content, rec.type, rec.proxied, rid)
        return rid

    def update(self, existing, rec):
        self.records[existing.external_id] = ProviderRecord(rec.name, rec.content, rec.type, rec.proxied, existing.external_id)
        return existing.external_id

    def delete(self, existing):
        self.records.pop(existing.external_id, None)

    def close(self):
        pass


def _setup(client):
    token = register(client)
    report(client, token, [
        container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"}),
        container("web", {"control-plane.dns.internal": "true", "control-plane.host": "antrian.rsud.go.id", "control-plane.dns.public": "true"}),
    ], public_ip="203.0.113.5")
    return token


def test_sync_creates_updates_deletes(client, db):
    token = _setup(client)
    pi, cf = FakeProvider("pihole"), FakeProvider("cloudflare", zone="rsud.go.id")
    pi.create(DesiredRecord("manual.rs.local", "10.9.9.9"))  # record manual: tidak boleh disentuh
    s = Settings()

    res = run_sync(db, s, [pi, cf])
    assert not res.errors
    assert sorted((r.name, r.content) for r in pi.records.values()) == [
        ("antrian.rsud.go.id", "10.0.0.11"), ("app.rs.local", "10.0.0.11"), ("manual.rs.local", "10.9.9.9")]
    assert [(r.name, r.content) for r in cf.records.values()] == [("antrian.rsud.go.id", "203.0.113.5")]
    assert db.query(DnsRecord).count() == 3

    # sync kedua: tidak ada perubahan
    assert run_sync(db, s, [pi, cf]).actions == []

    # IP node berubah -> update
    node = client.get("/api/nodes", auth=ADMIN).json()[0]
    client.patch(f"/api/nodes/{node['id']}", auth=ADMIN, json={"internal_ip_override": "10.0.0.99"})
    res = run_sync(db, s, [pi, cf])
    assert any("ubah app.rs.local" in a for a in res.actions)
    assert {r.content for r in pi.records.values() if r.name == "app.rs.local"} == {"10.0.0.99"}

    # container hilang -> record milik control-plane dihapus, record manual tetap
    report(client, token, [])
    run_sync(db, Settings(dns_delete_delay=0), [pi, cf])
    assert [r.name for r in pi.records.values()] == ["manual.rs.local"]
    assert cf.records == {}


def test_conflict_with_manual_record_skipped(client, db):
    _setup(client)
    pi = FakeProvider("pihole")
    pi.create(DesiredRecord("app.rs.local", "10.1.1.1"))
    res = run_sync(db, Settings(), [pi])
    assert any("dilewati app.rs.local" in a for a in res.actions)
    assert [r.content for r in pi.records.values() if r.name == "app.rs.local"] == ["10.1.1.1"]


def test_dry_run_changes_nothing(client, db):
    _setup(client)
    pi = FakeProvider("pihole")
    res = run_sync(db, Settings(dns_dry_run=True), [pi])
    assert res.actions and all("(simulasi)" in a for a in res.actions)
    assert pi.records == {} and db.query(DnsRecord).count() == 0


def _dns_audit(db):
    return [a.detail for a in db.query(AuditLog).filter_by(action="dns.sync").order_by(AuditLog.id)]


def test_recreated_container_keeps_dns(client, db, monkeypatch):
    """docker compose down lalu up: record tidak boleh sempat hilang."""
    now = [1000.0]
    monkeypatch.setattr(dns_sync.time, "monotonic", lambda: now[0])
    token, pi = register(client), FakeProvider("pihole")
    app = [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})]
    s = Settings(dns_delete_delay=600)

    def sync(containers, after):
        now[0] += after
        report(client, token, containers)
        return run_sync(db, s, [pi])

    sync(app, 0)
    assert "tunda hapus app.rs.local" in sync([], 0).actions[0]
    sync([], 599)
    assert list(pi.records) == ["id1"]
    assert sync(app, 10).actions == []  # kembali dipakai, hitungannya ikut dibatalkan
    sync([], 0)
    sync([], 599)
    assert list(pi.records) == ["id1"]
    assert sync([], 1).applied == {"[pihole] hapus app.rs.local (10.0.0.11)"}
    assert pi.records == {} and db.query(DnsRecord).count() == 0


def test_repeated_results_logged_once(client, db):
    token, pi = register(client), FakeProvider("pihole")
    report(client, token, [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    for _ in range(3):
        run_sync(db, Settings(dns_dry_run=True), [pi])
    assert len(_dns_audit(db)) == 1

    pi.create(DesiredRecord("app.rs.local", "10.1.1.1"))
    for _ in range(3):
        run_sync(db, Settings(), [pi])
    assert len(_dns_audit(db)) == 2 and "dilewati" in _dns_audit(db)[1]

    # gagal terus: rencana dan error-nya dicatat sekali
    pi.records.clear()
    create, pi.create = pi.create, lambda rec: 1 / 0
    for _ in range(3):
        run_sync(db, Settings(), [pi])
    assert len(_dns_audit(db)) == 3

    # perubahan nyata selalu dicatat, walaupun sama persis dengan sebelumnya
    pi.create = create
    for _ in range(2):
        run_sync(db, Settings(), [pi])
        pi.records.clear()
    assert len(_dns_audit(db)) == 5


def test_old_audit_is_pruned(db):
    db.add_all([AuditLog(actor="x", action=f"umur-{d}", at=utcnow() - timedelta(days=d)) for d in (1, 400)])
    db.commit()
    prune_audit(db, Settings(audit_keep_days=0))
    assert db.query(AuditLog).count() == 2
    prune_audit(db, Settings(audit_keep_days=365))
    assert [a.action for a in db.query(AuditLog)] == ["umur-1"]


# ---------- provider HTTP (API tiruan) ----------
def test_pihole_v6_api():
    hosts = ["10.0.0.5 old.rs.local"]
    calls = []

    def handler(req: httpx.Request):
        calls.append((req.method, req.url.path))
        if req.url.path == "/api/auth" and req.method == "POST":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "SID1"}})
        assert req.headers.get("X-FTL-SID") == "SID1"
        if req.url.path == "/api/config/dns/hosts" and req.method == "GET":
            return httpx.Response(200, json={"config": {"dns": {"hosts": list(hosts)}}})
        entry = httpx.URL(str(req.url)).path.removeprefix("/api/config/dns/hosts/")
        if req.method == "PUT":
            hosts.append(entry)
            return httpx.Response(201, json={})
        if req.method == "DELETE":
            hosts.remove(entry)
            return httpx.Response(204)
        return httpx.Response(404)

    p = PiholeProvider("http://pihole", "pw", client=httpx.Client(base_url="http://pihole", transport=httpx.MockTransport(handler)))
    assert p.get("old.rs.local", "A")[0].content == "10.0.0.5"
    p.create(DesiredRecord("new.rs.local", "10.0.0.6"))
    assert "10.0.0.6 new.rs.local" in hosts
    p.update(p.get("old.rs.local", "A")[0], DesiredRecord("old.rs.local", "10.0.0.7"))
    assert hosts == ["10.0.0.6 new.rs.local", "10.0.0.7 old.rs.local"]
    assert ("PUT", "/api/config/dns/hosts/10.0.0.6 new.rs.local") in calls


def test_cloudflare_api():
    store = {}

    def handler(req: httpx.Request):
        assert req.headers["Authorization"] == "Bearer TOKEN"
        path = req.url.path.removeprefix("/client/v4")
        if path == "/zones":
            return httpx.Response(200, json={"success": True, "result": [{"name": "rsud.go.id", "id": "Z1"}],
                                             "result_info": {"total_pages": 1}})
        if path == "/zones/Z1/dns_records" and req.method == "GET":
            name = req.url.params["name"]
            return httpx.Response(200, json={"success": True, "result": [r for r in store.values() if r["name"] == name]})
        if path == "/zones/Z1/dns_records" and req.method == "POST":
            body = __import__("json").loads(req.content)
            assert body["comment"] == "managed-by=control-plane"
            rec = {**body, "id": f"R{len(store) + 1}"}
            store[rec["id"]] = rec
            return httpx.Response(200, json={"success": True, "result": rec})
        if req.method == "DELETE":
            store.pop(path.rsplit("/", 1)[-1])
            return httpx.Response(200, json={"success": True, "result": {}})
        return httpx.Response(404, json={"success": False, "errors": ["?"]})

    http = httpx.Client(base_url="https://api.cloudflare.com/client/v4", transport=httpx.MockTransport(handler))
    p = CloudflareProvider("TOKEN", client=http)
    assert p.supports("antrian.rsud.go.id") and not p.supports("example.com")
    rid = p.create(DesiredRecord("antrian.rsud.go.id", "203.0.113.5", proxied=True))
    (got,) = p.get("antrian.rsud.go.id", "A")
    assert got.external_id == rid and got.proxied
    p.delete(got)
    assert store == {}


def test_dns_page_links_hostname(client):
    from app.db import SessionLocal

    token = register(client)
    report(client, token, [container("whoami", {"control-plane.dns.internal": "true", "control-plane.host": "whoami.rs.local"}, ports=[{"private": 80}])])
    with SessionLocal() as db:
        db.add_all([DnsRecord(provider="pihole", name=n, content="10.0.0.11") for n in ("whoami.rs.local", "lama.rs.local")])
        db.add(DnsRecord(provider="cloudflare", name="whoami.rs.local", content="203.0.113.5", proxied=True))
        db.commit()
    page = client.get("/ui/dns", auth=ADMIN).text
    assert '<a href="https://whoami.rs.local" target="_blank"' in page
    assert '<a href="/ui/routes/1" title="Edit route whoami"' in page and page.count('href="/ui/routes/') == 1
    assert "<code>lama.rs.local</code>" in page  # tanpa route aktif -> bukan link
    assert page.count(">whoami.rs.local</a>") == 1  # dua penyedia, satu baris
    assert "A, Pi-hole" in page and "A, Cloudflare lewat proxy" in page


def test_unreachable_provider_is_tried_once(client, db):
    """Pi-hole yang mati tidak boleh ditunggu lagi untuk setiap hostname. Penyedia lain tetap jalan."""
    token = register(client)
    report(client, token, [container(f"a{i}", {"control-plane.dns.internal": "true", "control-plane.host": f"a{i}.rs.local", "control-plane.dns.public": "true"})
                           for i in range(5)], public_ip="203.0.113.5")
    calls = []

    class Down(FakeProvider):
        def get(self, h, t):
            calls.append(h)
            raise httpx.ConnectTimeout("")

    cf = FakeProvider("cloudflare")
    res = run_sync(db, Settings(), [Down("pihole"), cf])
    assert len(calls) == 1 and res.errors == ["[pihole] ConnectTimeout"]
    assert len(cf.records) == 5


def _records(p):
    return {(r.name, r.content, r.proxied) for r in p.records.values()}


def test_node_dns_like_magicdns(client, db, monkeypatch):
    """CP_NODE_DNS_DOMAIN membuat route DNS node: tanpa tujuan, Pi-hole dan Cloudflare private."""
    token = register(client, "VM_Lab.1")
    report(client, token, [])
    pi, cf = FakeProvider("pihole"), FakeProvider("cloudflare", zone="rs.id")
    settings = Settings(dns_delete_delay=0)
    monkeypatch.setattr(dns_sync, "get_settings", lambda: settings)  # sync di background memakai setelan yang sama

    def sync(domain):
        settings.node_dns_domain = domain
        assert not run_sync(db, settings, [pi, cf]).errors
        db.expire_all()

    def node_routes():
        return list(db.scalars(select(Route).where(Route.source == "node")))

    sync("")
    assert pi.records == cf.records == {} and node_routes() == []
    sync("bukan domain!")
    assert pi.records == cf.records == {} and node_routes() == []
    sync(" Node.RS.id. ")
    assert _records(pi) == _records(cf) == {("vm-lab-1.node.rs.id", "10.0.0.11", False)}
    [r] = node_routes()
    assert (r.name, r.rule, r.target_url, r.container_name) == ("dns-node", "Host(`vm-lab-1.node.rs.id`)", "", "")
    sync("node.rs.id")
    assert len(node_routes()) == 1  # tidak dibuat dobel

    # tanpa tujuan: tidak dikirim ke Traefik dan bukan masalah
    assert "dns-node" not in client.get("/api/nodes/1/config", auth=ADMIN).text
    page = client.get(f"/ui/routes/{r.id}").text
    assert "DNS saja" in page and "Hapus route" not in page and 'value="none" checked' in page
    assert 'id="node-dns"' not in client.get("/ui/dns").text  # tidak ada lagi panel khusus
    assert "DNS node" in client.get("/ui/nodes/1").text

    # bisa diedit, kecuali hostname
    client.post(f"/ui/routes/{r.id}", data={"rule": "Host(`lain.rs.id`)", "enabled": "true", "cf_target": "private"})
    db.expire_all()
    assert r.rule == "Host(`vm-lab-1.node.rs.id`)" and not r.dns_internal
    sync("node.rs.id")
    assert pi.records == {} and _records(cf) == {("vm-lab-1.node.rs.id", "10.0.0.11", False)}
    client.post(f"/ui/routes/{r.id}", data={"rule": r.rule, "enabled": "true", "target_url": "http://10.0.0.11:8080",
                                            "dns_internal": "true", "cf_target": "private"})
    assert "vm-lab-1.node.rs.id" in client.get("/api/nodes/1/config", auth=ADMIN).text

    # tidak bisa dihapus
    assert client.delete(f"/api/routes/{r.id}", auth=ADMIN).status_code == 400
    db.expire_all()
    assert node_routes() == [r]

    sync("")  # dikosongkan: route dihapus, record lama dihapus setelah delay (0 detik)
    assert node_routes() == []
    sync("")
    assert pi.records == cf.records == {}


def test_dns_entry_without_agent(client, db):
    """DNS tambahan untuk server tanpa agent: menang atas route node, dan bisa diubah lalu dihapus."""
    _setup(client)  # node meminta app.rs.local lewat label
    r = client.post("/ui/dns/entries", auth=ADMIN, data={"hostname": "App.rs.local", "ip": "10.0.0.20", "pihole": "true"},
                    follow_redirects=False)
    assert "ok=dns-entry" in r.headers["location"]
    client.post("/ui/dns/entries", auth=ADMIN, data={"hostname": "nas.rsud.go.id", "ip": "45.10.10.9",
                                                     "cloudflare": "true", "proxied": "true"})
    pi, cf = FakeProvider("pihole"), FakeProvider("cloudflare", zone="rsud.go.id")
    run_sync(db, Settings(), [pi, cf])
    got = {(x.name, x.content, x.proxied) for x in [*pi.records.values(), *cf.records.values()]}
    assert ("app.rs.local", "10.0.0.20", False) in got
    assert ("nas.rsud.go.id", "45.10.10.9", True) in got
    assert not dns_sync.hostname_conflicts(db, Settings())
    page = client.get("/ui/dns", auth=ADMIN).text
    assert "nas.rsud.go.id" in page and "DNS tambahan" in page

    # proxy untuk IP private ditolak, IPv6 ditolak
    for ip, extra in (("10.0.0.5", {"cloudflare": "true", "proxied": "true"}), ("::1", {"pihole": "true"})):
        r = client.post("/ui/dns/entries", auth=ADMIN, data={"hostname": "x.rs.local", "ip": ip, **extra}, follow_redirects=False)
        assert "error=" in r.headers["location"]

    from app.models import DnsEntry
    e = db.scalar(select(DnsEntry).where(DnsEntry.hostname == "app.rs.local"))
    client.post(f"/ui/dns/entries/{e.id}/delete", auth=ADMIN)
    db.expire_all()
    assert db.scalar(select(DnsEntry).where(DnsEntry.hostname == "app.rs.local")) is None
