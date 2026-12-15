"""Batas kepercayaan: node tidak boleh merebut milik node lain, operator tidak boleh melampaui haknya."""
import asyncio
import json
import threading
import time

import httpx
import pytest
from conftest import ADMIN, approve_claim, container, get_config, register, report
from test_agent import ATTRS, FakeDocker
from test_dns import FakeProvider

from app.config import Settings, get_settings
from app.db import SessionLocal, engine
from app.dns import sync as dns_sync
from app.dns.base import DesiredRecord
from app.dns.sync import desired_records, run_sync
from app.main import MAX_BODY, app
from app.models import DnsRecord, HostnameOwner, Node, Route
from app.validate import is_hostname, is_ip
from cp_agent.main import Agent, AgentConfig

OPERATOR = ("operator", "secret-op")
HOST = "simrs.rsud.id"
S = Settings(dns_delete_delay=0)


def labels(host=HOST, public=True):
    return {"control-plane.dns.internal": "true", "control-plane.host": host, "control-plane.dns.public": str(public).lower()}


def sync(db, *providers):
    res = run_sync(db, S, list(providers))
    assert not res.errors
    return res


def content(p):
    return {r.name: r.content for r in p.records.values()}


@pytest.fixture
def cf():
    return FakeProvider("cloudflare", zone="rsud.id")


# ---------- 1. kepemilikan hostname ----------
def test_label_cannot_steal_hostname_of_other_node(client, db, cf):
    pi, vm_b = FakeProvider("pihole"), register(client, "vm-b")
    report(client, vm_b, [container("simrs", labels())], public_ip="203.0.113.5")
    sync(db, cf, pi)
    evil = register(client, "000")  # menurut abjad lebih dulu dari vm-b
    report(client, evil, [container("x", labels())], public_ip="198.51.100.66", internal_ip="10.6.6.6")
    sync(db, cf, pi)
    assert content(cf) == {HOST: "203.0.113.5"} and content(pi) == {HOST: "10.0.0.11"}

    # container asli sedang dibuat ulang: hostname tidak jatuh ke node lain
    report(client, vm_b, [], public_ip="203.0.113.5")
    sync(db, cf, pi)
    assert content(cf) == content(pi) == {}
    report(client, vm_b, [container("simrs", labels())], public_ip="203.0.113.5")
    sync(db, cf, pi)
    assert content(cf) == {HOST: "203.0.113.5"}


def test_internal_hostname_not_published_by_other_node(client, db, cf):
    report(client, register(client, "vm-b"), [container("simrs", labels(public=False))])
    sync(db, cf, FakeProvider("pihole"))
    report(client, register(client, "000"), [container("x", labels())], public_ip="198.51.100.66")
    sync(db, cf, FakeProvider("pihole"))
    assert content(cf) == {}


def test_upgrade_keeps_node_of_existing_record(client, db, cf):
    """Database lama belum mencatat pemilik: node yang IP-nya sedang terpasang yang dipakai."""
    for name, ip in (("vm-a", "203.0.113.1"), ("vm-b", "203.0.113.2")):
        report(client, register(client, name), [container("simrs", labels())], public_ip=ip)
    db.query(HostnameOwner).delete()  # worker di latar belakang bisa sudah mencatatnya
    db.add(DnsRecord(provider="cloudflare", name=HOST, content="203.0.113.2"))
    db.commit()
    assert desired_records(db, S)["cloudflare"][(HOST, "A")].content == "203.0.113.2"


def test_reported_ip_does_not_beat_route_made_on_server(no_worker, client, db, cf):
    """Pemilik lama dihapus. Node lain yang mengaku memakai IP-nya tidak boleh mengalahkan route di server."""
    evil, owner = register(client, "000"), register(client, "vm-b")
    report(client, owner, [container("simrs", labels())], public_ip="203.0.113.5")
    sync(db, cf)
    report(client, register(client, "vm-c"), [], public_ip="203.0.113.9")
    assert client.post("/api/routes", auth=ADMIN, json={
        "node_id": 3, "name": "simrs", "hostnames": [HOST], "target_url": "http://10.0.0.9", "dns_public": True}).status_code == 201
    report(client, evil, [container("x", labels())], public_ip="203.0.113.5")
    client.delete("/api/nodes/2", auth=ADMIN)
    db.expire_all()
    sync(db, cf)
    report(client, evil, [container("x", labels())], public_ip="198.51.100.66")
    sync(db, cf)
    assert content(cf) == {HOST: "203.0.113.9"}


def test_older_node_wins_when_same_ip_is_reported(no_worker, client, db):
    for name in ("vm-b", "000"):  # "000" lebih dulu menurut abjad, tetapi terdaftar belakangan
        report(client, register(client, name), [container("simrs", labels())], public_ip="203.0.113.5")
    db.query(HostnameOwner).delete()
    db.add(DnsRecord(provider="cloudflare", name=HOST, content="203.0.113.5"))
    db.commit()
    desired_records(db, S)
    db.commit()
    assert db.get(HostnameOwner, ("cloudflare", HOST)).node_id == 1


def test_admin_moves_hostname(client, db, cf, monkeypatch):
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "t")
    vm_b = register(client, "vm-b")
    report(client, vm_b, [container("simrs", labels())], public_ip="203.0.113.5")
    sync(db, cf)
    report(client, register(client, "vm-c"), [container("simrs", labels())], public_ip="203.0.113.9")
    move = {"provider": "cloudflare", "name": HOST, "node_id": 2}
    assert move.items() <= client.get("/api/dns/conflicts", auth=ADMIN).json()[-1].items()
    assert f"<b>{HOST}</b> (Cloudflare) milik node vm-b" in client.get("/ui/dns").text

    assert client.post("/api/dns/move", auth=OPERATOR, json=move).status_code == 403
    assert client.post("/api/dns/move", auth=ADMIN, json={**move, "name": "lain.rsud.id"}).status_code == 409
    assert client.post("/ui/dns/move", data=move, follow_redirects=False).status_code == 303
    sync(db, cf)
    assert content(cf) == {HOST: "203.0.113.9"}


def test_route_made_on_server_takes_over_unused_hostname(client, db, cf):
    vm_b = register(client, "vm-b")
    report(client, vm_b, [container("simrs", labels())], public_ip="203.0.113.5")
    report(client, register(client, "vm-c"), [], public_ip="203.0.113.9")
    sync(db, cf)
    r = client.post("/api/routes", auth=ADMIN, json={
        "node_id": 2, "name": "simrs", "hostnames": [HOST], "target_url": "http://10.0.0.9", "dns_public": True})
    assert r.status_code == 201
    sync(db, cf)
    assert content(cf) == {HOST: "203.0.113.5"}  # masih dipakai vm-b
    report(client, vm_b, [])
    sync(db, cf)
    assert content(cf) == {HOST: "203.0.113.9"}


def test_deleting_node_releases_hostname(client, db):
    report(client, register(client, "vm-b"), [container("simrs", labels())])
    sync(db, FakeProvider("pihole"))
    assert db.query(HostnameOwner).count() == 1
    client.delete("/api/nodes/1", auth=ADMIN)
    db.expire_all()
    assert db.query(HostnameOwner).count() == 0


def test_manual_record_with_same_content_is_not_adopted(client, db, cf):
    cf.create(DesiredRecord("www.rsud.id", "203.0.113.80"))
    evil = register(client, "x")
    for ip in ("203.0.113.80", "198.51.100.66"):  # samakan dulu dengan record manual, lalu ganti
        report(client, evil, [container("x", labels("www.rsud.id"))], public_ip=ip)
        sync(db, cf)
        assert content(cf) == {"www.rsud.id": "203.0.113.80"}
    report(client, evil, [])
    sync(db, cf)
    assert content(cf) == {"www.rsud.id": "203.0.113.80"} and db.query(DnsRecord).count() == 0


def test_adopt_setting_still_works(client, db, cf):
    cf.create(DesiredRecord(HOST, "203.0.113.5"))
    report(client, register(client), [container("simrs", labels())], public_ip="203.0.113.5")
    run_sync(db, Settings(dns_adopt_existing=True), [cf])
    assert db.query(DnsRecord).count() == 1


def test_label_publishes_only_allowed_domains_to_pihole(no_worker, client, db, cf):
    evil = register(client, "vm-a")
    report(client, evil, [container(f"c{i}", labels(h)) for i, h in enumerate(
        ("a.rs.local", "rs.local", "login.example.com", "evilrs.local", "www.rsud.id"))], public_ip="203.0.113.5")

    def names(domains):
        pi = FakeProvider("pihole")
        s = Settings(dns_delete_delay=0, pihole_domains=domains)
        assert not run_sync(db, s, [pi]).errors
        db.query(DnsRecord).delete()
        db.commit()
        return {r.name for r in pi.records.values()}

    assert names("") == names(" , ") == set()
    assert names("*.RS.local., rsud.id") == {"a.rs.local", "rs.local", "www.rsud.id"}
    run_sync(db, Settings(pihole_domains=""), [cf])
    assert set(content(cf)) == {"www.rsud.id"}  # Cloudflare dibatasi oleh tokennya sendiri

    # route di server tidak dibatasi, dan tidak terhalang label node lain
    report(client, register(client, "vm-b"), [], internal_ip="10.0.0.12")
    assert client.post("/api/routes", auth=OPERATOR, json={
        "node_id": 2, "name": "x", "hostnames": ["login.example.com"], "target_url": "http://10.0.0.9", "dns_internal": True}).status_code == 201
    assert desired_records(db, Settings(pihole_domains=""))["pihole"].keys() == {("login.example.com", "A")}
    assert not [c for c in dns_sync.hostname_conflicts(db, Settings(pihole_domains="")) if c.provider == "pihole"]


def test_blocked_domain_still_protects_internal_hostname(no_worker, client, db, cf):
    s = Settings(dns_delete_delay=0, pihole_domains="")
    report(client, register(client, "vm-b"), [container("simrs", labels(public=False))])
    run_sync(db, s, [cf])
    report(client, register(client, "000"), [container("x", labels())], public_ip="198.51.100.66")
    run_sync(db, s, [cf])
    assert content(cf) == {}


def test_clearing_domains_removes_label_records(no_worker, client, db):
    pi = FakeProvider("pihole")
    report(client, register(client), [container("app", labels("app.rs.local"))])
    sync(db, pi)
    assert len(pi.records) == 1
    run_sync(db, Settings(dns_delete_delay=0, pihole_domains=""), [pi])
    assert pi.records == {}


def test_dns_page_lists_blocked_hostnames(client, monkeypatch):
    s = get_settings()
    for k, v in (("pihole_url", "http://pihole"), ("pihole_password", "x"), ("pihole_domains", "")):
        monkeypatch.setattr(s, k, v)
    monkeypatch.setattr(dns_sync, "build_providers", lambda s: [])
    report(client, register(client), [container("app", labels("app.rs.local"))])
    page = client.get("/ui/dns").text
    assert "1 hostname dari label tidak didaftarkan" in page and "app.rs.local" in page
    monkeypatch.setattr(s, "pihole_domains", "rs.local")
    assert "tidak didaftarkan ke Pi-hole" not in client.get("/ui/dns").text


# ---------- 2. pendaftaran node ----------
def test_taken_name_needs_approval_and_old_agent_keeps_working(client):
    old = register(client, "vm-b")
    report(client, old, [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    r = client.post("/api/agent/register", json={"name": "vm-b"}, headers={"Authorization": "Bearer enroll-123"})
    new = {"Authorization": f"Bearer {r.json()['token']}"}
    assert r.json()["status"] == "pending"
    for method, url in (("POST", "report"), ("GET", "config"), ("GET", "wait")):
        assert client.request(method, f"/api/agent/{url}", headers=new, json={}).status_code == 403
    assert "app" in get_config(client, old)["config"]["http"]["routers"]
    assert "Agent lain mendaftar" in client.get("/").text and "Agent lain mendaftar" in client.get("/ui/nodes/1").text

    approve_claim(client, approve=False)
    assert client.get("/api/agent/config", headers=new).status_code == 401
    assert get_config(client, old)["config"]


def test_approval_only_covers_the_claim_admin_saw(client):
    register(client, "vm-b")
    register(client, "vm-b")
    seen = client.get("/api/nodes", auth=ADMIN).json()[0]["claim"]
    last = register(client, "vm-b")
    body = {"claim": seen, "approve": True}
    assert client.post("/api/nodes/1/claim", auth=ADMIN, json=body).status_code == 409
    assert client.post("/api/nodes/1/claim", auth=ADMIN, json={"claim": "", "approve": True}).status_code == 409
    assert client.post("/api/nodes/1/claim", auth=OPERATOR, json=body).status_code == 403
    claim = client.get("/api/nodes", auth=ADMIN).json()[0]["claim"]
    r = client.post("/ui/nodes/1/claim", data={"claim": claim, "decision": "approve"}, follow_redirects=False)
    assert r.headers["location"].endswith("ok=claim-approved")
    report(client, last, [])


def test_disabled_node_cannot_rejoin_with_new_name(client):
    register(client, "vm-b")
    client.patch("/api/nodes/1", auth=ADMIN, json={"status": "disabled"})
    assert report(client, register(client, "vm-baru"), [])["status"] == "pending"
    client.patch("/api/nodes/1", auth=ADMIN, json={"status": "approved"})
    assert report(client, register(client, "vm-lain"), [])["status"] == "approved"


def test_agent_waits_for_approval(client, tmp_path):
    register(client, "vm-c")
    cfg = AgentConfig(server_url="http://testserver", enroll_token="enroll-123", node_name="vm-c",
                      internal_ip="10.0.0.12", traefik_file=tmp_path / "cp.yml", state_dir=tmp_path / "st")
    agent = Agent(cfg, docker_client=FakeDocker([ATTRS]), http=client)
    agent.sync_once()
    token = agent.token()
    assert not cfg.traefik_file.exists()
    agent.sync_once()
    assert agent.token() == token  # tidak mendaftar berulang-ulang
    approve_claim(client)
    agent.sync_once()
    assert "whoami.rs.local" in cfg.traefik_file.read_text()


# ---------- 3. long-poll ----------
def test_long_poll_does_not_hold_database_connection(client):
    token = register(client)
    h = report(client, token, [])["config_hash"]
    auth = {"Authorization": f"Bearer {token}"}
    before = engine.pool.checkedout()

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
            waits = [asyncio.create_task(c.get("/api/agent/wait", params={"hash": h, "timeout": 3}, headers=auth))
                     for _ in range(10)]
            await asyncio.sleep(1.5)  # semua sudah lolos autentikasi dan sedang menunggu
            held = min([engine.pool.checkedout() for _ in range(5) if not await asyncio.sleep(0.05)])
            return held, [r.status_code for r in await asyncio.gather(*waits)]

    held, codes = asyncio.run(run())
    assert held <= before and codes == [200] * 10


# ---------- 4. template Traefik ----------
def test_template_rejected_in_route_and_middleware(client):
    report(client, register(client), [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    base = {"node_id": 1, "name": "a", "hostnames": ["a.rs.local"], "target_url": "http://10.0.0.9"}
    for bad in ({"target_url": 'http://x{{ env "A" }}'}, {"hostnames": None, "rule": "Host(`a`) {{ nope }}"},
                {"middlewares": ["{{ nope }}"]}, {"entrypoints": ["{{ nope }}"]}, {"cert_resolver": "{{ nope }}"}):
        assert client.post("/api/routes", auth=OPERATOR, json={**base, **bad}).status_code == 422, bad
    assert client.patch("/api/routes/1", auth=OPERATOR, json={"target_url": "http://{{ nope }}"}).status_code == 422
    r = client.post("/ui/routes/1", data={"rule": "{{ nope }}", "container_name": "app"}, follow_redirects=False)
    assert "error=" in r.headers["location"]
    assert client.put("/api/middlewares/m", auth=ADMIN, json={"config": {"a": {"b": "{{ nope }}"}}}).status_code == 422


def test_template_from_label_never_reaches_node(client):
    token = register(client)
    report(client, token, [
        container("good", {"control-plane.dns.internal": "true", "control-plane.host": "good.rs.local"}),
        container("bad", {"traefik.enable": "true", "traefik.http.routers.bad.rule": "Host(`b.rs.local`) {{ nope }}",
                          "traefik.http.middlewares.m1.headers.x": "{{ nope }}",
                          "traefik.http.middlewares.{{m2.headers.x": "y",
                          "traefik.http.middlewares.ok.headers.x": "y"}),
        container("net", {"control-plane.dns.internal": "true", "control-plane.host": "n.rs.local"}, networks={"proxy": "{{ nope }}"}),
    ])
    http = get_config(client, token)["config"]["http"]
    assert set(http["routers"]) == set(http["services"]) == {"good"} and set(http["middlewares"]) == {"ok"}
    assert "Ditolak" in client.get("/ui/nodes/1").text


# ---------- 5. hostname dan IP ----------
def test_validators():
    assert all(map(is_hostname, ("nas", "a.rs.local", "a_b-c.rs.id")))
    assert not any(map(is_hostname, ("", "a b", "a.rs.local\n", "a..b", "*.rs.id", "a/b", "x" * 64)))
    assert is_ip("10.0.0.1") and is_ip("fd00::1")
    assert not any(map(is_ip, ("", "10.0.0.1 nas.rs.local", "fe80::1%x nas.rs.local", "10.0.0.1\n", "<html>")))


def test_extra_hostname_cannot_be_smuggled_to_pihole(client, db):
    token = register(client)
    report(client, token, [
        container("x", {"control-plane.dns.internal": "true", "control-plane.host": "x.rs.local nas.rs.local"}),
        container("ok", {"control-plane.dns.internal": "true", "control-plane.host": "ok.rs.local"})])
    assert set(desired_records(db, S)["pihole"]) == {("ok.rs.local", "A")}
    r = client.post("/api/routes", auth=OPERATOR, json={
        "node_id": 1, "name": "b", "hostnames": ["x.rs.local nas.rs.local"], "target_url": "http://10.0.0.9"})
    assert r.status_code == 422

    # IP dari agent: yang tidak valid diabaikan, sisa laporannya tetap diterima
    report(client, token, [container("ok", {"control-plane.dns.internal": "true", "control-plane.host": "ok.rs.local"})], internal_ip="10.6.6.6 nas.rs.local")
    assert client.get("/api/nodes", auth=ADMIN).json()[0]["internal_ip"] == "10.0.0.11"


def test_ip_override_validated(client):
    register(client)
    assert client.patch("/api/nodes/1", auth=ADMIN, json={"internal_ip_override": "1.2.3.4 nas"}).status_code == 422
    r = client.post("/ui/nodes/1", data={"status": "approved", "public_ip_override": "salah"}, follow_redirects=False)
    assert "error=" in r.headers["location"]
    r = client.post("/ui/nodes/1", data={"status": "approved", "public_ip_override": " 203.0.113.5 "}, follow_redirects=False)
    assert "ok=node" in r.headers["location"]
    assert client.get("/api/nodes", auth=ADMIN).json()[0]["public_ip_override"] == "203.0.113.5"


def test_api_docs_need_login(anon):
    for path in ("/docs", "/openapi.json"):
        r = anon.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == f"/login?next={path}"
    assert anon.get("/redoc", follow_redirects=False).status_code == 404

    anon.post("/login", data={"username": OPERATOR[0], "password": OPERATOR[1]})
    assert "/openapi.json" in anon.get("/docs").text
    assert "/api/routes" in anon.get("/openapi.json").json()["paths"]


# ---------- data dari node ----------
def nested(depth):
    v = "x"
    for _ in range(depth):
        v = {"a": v}
    return v


def raw_report(client, token, body):
    # json.dumps menulis surrogate sebagai \ud800, seperti yang bisa dikirim node
    return client.post("/api/agent/report", content=json.dumps(body),
                       headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})


BAD = "a\ud800b"


@pytest.mark.parametrize("body", [
    {"host": {"hostname": BAD, BAD: 1}},
    {"host": {"hostname": "vm-b", "x": nested(300)}},
    {"host": {"hostname": "vm-b", "x": nested(900)}},
    {"containers": [container("web", {"x": BAD, BAD: "y"}, networks={BAD: BAD})]},
    {"containers": [container("web", {"traefik.enable": "true", "traefik.http.routers.w.rule": "Host(`a.rs.local`)",
                                      "traefik.http.routers.w.middlewares": BAD})]},
    {"containers": [container("web", {"traefik.enable": "true", "traefik.http.middlewares.m." + "a." * 9990 + "b": "1"})]},
])
def test_bad_report_does_not_break_admin(client, body):
    token = register(client)
    assert raw_report(client, token, body).status_code == 200
    for url in ("/", "/ui/dns", "/ui/nodes/1", "/api/nodes", "/api/containers", "/api/routes"):
        assert client.get(url, auth=ADMIN).status_code == 200, url
    get_config(client, token)
    assert client.patch("/api/nodes/1", auth=ADMIN, json={"status": "disabled"}).status_code == 200
    assert client.delete("/api/nodes/1", auth=ADMIN).status_code < 300


def test_very_deep_report_is_harmless(client):
    token = register(client)
    body = '{"host": {"x": ' + '{"a":' * 9988 + "1" + "}" * 9988 + "}}"
    client.post("/api/agent/report", content=body,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    assert client.get("/").status_code == 200
    assert client.get("/api/nodes", auth=ADMIN).status_code == 200
    assert client.delete("/api/nodes/1", auth=ADMIN).status_code < 300


def test_normal_report_is_kept_as_is(client):
    host = {"hostname": "vm-é", "cpu": 4, "ips": [{"iface": "eth0", "ip": "10.0.0.11"}]}
    report(client, register(client), [container("web", {"ket": "naïve 😀"})], host=host)
    assert client.get("/api/nodes", auth=ADMIN).json()[0]["host_info"] == host
    assert client.get("/api/containers", auth=ADMIN).json()[0]["labels"] == {"ket": "naïve 😀"}


@pytest.mark.parametrize("url", ["/api/agent/report", "/login", "/ui/certificates/new"])
def test_large_body_is_refused_before_login(anon, url):
    assert anon.post(url, content=b"x" * (MAX_BODY + 1), headers={"Content-Type": "application/json"},
                     follow_redirects=False).status_code == 413


def test_backup_upload_has_its_own_limit(client):
    r = client.post("/ui/backup/restore", files={"file": ("x.db.gz.enc", b"x" * (50 * 1024 * 1024))})
    assert r.status_code == 422 and "terlalu besar" not in r.text  # sampai ke pemeriksaan isi file


def test_unsendable_route_is_refused(client):
    token = register(client)
    report(client, token, [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    base = {"node_id": 1, "name": "a", "hostnames": ["a.rs.local"], "target_url": "http://10.0.0.9"}

    def send(method, url, body, auth=OPERATOR):
        return client.request(method, url, auth=auth, content=json.dumps(body), headers={"Content-Type": "application/json"})

    for bad in ({"entrypoints": [BAD]}, {"middlewares": [BAD]}, {"target_url": f"http://{BAD}"}, {"hostnames": [BAD]}):
        assert send("POST", "/api/routes", {**base, **bad}).status_code == 422, bad
        assert send("PATCH", "/api/routes/1", bad).status_code == 422, bad
    assert send("PUT", "/api/middlewares/m", {"config": {"a": BAD}}, ADMIN).status_code == 422
    assert len(client.get("/api/routes", auth=ADMIN).json()) == 1


def test_unsendable_row_does_not_block_the_node(client, db):
    """Route yang telanjur tersimpan dari versi lama dilewati, sisanya tetap dikirim."""
    token = register(client)
    report(client, token, [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    db.add(Route(node_id=1, name="rusak", source="manual", rule="Host(`b.rs.local`)", target_url="http://10.0.0.9",
                 entrypoints=[BAD], middlewares=[]))
    db.get(Node, 1).label_middlewares = {"m": {"a": BAD}, "baik": {"a": "b"}}
    db.commit()
    http = get_config(client, token)["config"]["http"]
    assert list(http["routers"]) == ["app"] and http["middlewares"] == {"baik": {"a": "b"}}


# ---------- koneksi database ----------
@pytest.mark.parametrize("url, as_node", [
    ("/api/agent/config", True), ("/api/agent/wait?timeout=1", True), ("/api/routes", False),
    ("/api/certificates", False), ("/ui/audit", False),
])
def test_parallel_requests_do_not_stall_server(client, url, as_node):
    """Lebih banyak request daripada thread (40) dan koneksi (15). Bila macet, baru lepas setelah 30 detik."""
    token = register(client)
    report(client, token, [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    headers = {"Authorization": f"Bearer {token}"} if as_node else {}

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                     cookies=dict(client.cookies), timeout=60) as c:
            burst = [asyncio.create_task(c.get(url, headers=headers)) for _ in range(100)]
            await asyncio.sleep(0.2)
            start = time.perf_counter()
            assert (await c.get("/healthz")).status_code == 200
            return time.perf_counter() - start, {r.status_code for r in await asyncio.gather(*burst)}

    delay, codes = asyncio.run(run())
    assert delay < 10 and codes == {200}


@pytest.fixture
def no_worker(monkeypatch):
    """Tanpa sync otomatis, supaya hanya sync dari test yang berjalan. Harus disebut sebelum client."""
    monkeypatch.setattr(dns_sync.DnsSyncWorker, "run", lambda self: None)


def test_overlapping_manual_sync_is_refused(no_worker, client, monkeypatch):
    token = register(client)
    report(client, token, [container("app", {"control-plane.dns.internal": "true", "control-plane.host": "app.rs.local"})])
    started, release = threading.Event(), threading.Event()

    class Slow(FakeProvider):
        def get(self, h, t):
            started.set()
            assert release.wait(20)
            return super().get(h, t)

    built = []
    monkeypatch.setattr(dns_sync, "build_providers", lambda s: built.append(Slow("pihole")) or built[-1:])
    results = []
    first = threading.Thread(target=lambda: results.append(client.post("/api/dns/sync", auth=OPERATOR)))
    first.start()
    try:
        assert started.wait(10)
        assert client.post("/api/dns/sync", auth=OPERATOR).status_code == 409
        assert "sedang berjalan" in client.post("/ui/dns/sync").text
        report(client, token, [])  # laporan agent tetap diterima
        assert len(built) == 1
    finally:
        release.set()
        first.join(20)
    assert results[0].status_code == 200
    assert client.post("/api/dns/sync", auth=OPERATOR).status_code == 200  # boleh lagi setelah selesai


def test_worker_waits_for_its_turn(db):
    """Sync otomatis tidak boleh hilang hanya karena sync manual sedang berjalan."""
    done = threading.Event()

    def worker():
        with SessionLocal() as s:
            run_sync(s, S, [])
        done.set()

    with dns_sync._sync_lock:
        t = threading.Thread(target=worker)
        t.start()
        assert not done.wait(0.3)
    t.join(10)
    assert done.is_set()
