"""Teks UI yang harus sesuai dengan keadaan sebenarnya."""
import re
from datetime import timedelta

from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.dns import sync as dns_sync
from app.models import AcmeOrder, Certificate, Node, Route, utcnow
from conftest import ADMIN, container, register, report


def _node(client):
    h = register(client)
    report(client, h, [container("web", {"control-plane.host": "a.rs.local", "control-plane.port": "80"})])
    return client.get("/api/nodes", auth=ADMIN).json()[0]["id"]


def test_failed_sync_is_not_reported_as_success(client, monkeypatch):
    bad = dns_sync.SyncResult()
    bad.errors = ["[pihole] a.rs.local: timeout"]
    s = get_settings()
    monkeypatch.setattr(s, "pihole_url", "http://pihole")
    monkeypatch.setattr(s, "pihole_password", "x")
    monkeypatch.setattr(dns_sync, "last_result", bad)
    monkeypatch.setattr(dns_sync, "run_sync", lambda db: bad)
    page = client.post("/ui/dns/sync", auth=ADMIN).text
    assert "Sync DNS bermasalah" in page and "Sync DNS selesai." not in page and ">Bermasalah<" in page
    monkeypatch.setattr(dns_sync, "run_sync", lambda db: dns_sync.SyncResult())
    assert "Sync DNS selesai." in client.post("/ui/dns/sync", auth=ADMIN).text


def test_validation_error_has_no_library_prefix(client):
    page = client.post(f"/ui/nodes/{_node(client)}", auth=ADMIN,
                       data={"status": "approved", "internal_ip_override": "abc"}).text
    assert "bukan alamat IP yang benar" in page and "Value error" not in page


def test_route_delete_text_follows_dns_settings(client, monkeypatch):
    nid = _node(client)
    client.post(f"/ui/nodes/{nid}/routes", auth=ADMIN,
                data={"name": "lis", "hostnames": "lis.rs.local", "target_url": "http://10.0.0.5"})
    rid = next(r["id"] for r in client.get("/api/routes", auth=ADMIN).json() if r["name"] == "lis")
    assert "dihapus setelah sekitar 10 menit" in client.get(f"/ui/routes/{rid}", auth=ADMIN).text
    monkeypatch.setattr(get_settings(), "dns_delete_stale", False)
    assert "tidak dihapus otomatis" in client.get(f"/ui/routes/{rid}", auth=ADMIN).text


def test_expired_certificate_has_no_negative_days(client):
    with SessionLocal() as db:
        c = Certificate(name="lama", cert_pem="x", key_pem="x", domains=["a.rs.local"], issuer="CA", fingerprint="f",
                        not_before=utcnow() - timedelta(days=90), not_after=utcnow() - timedelta(days=3),
                        chain_complete=True)
        db.add(c)
        db.commit()
        cid = c.id
    page = client.get(f"/ui/certificates/{cid}", auth=ADMIN).text
    assert "(sudah kedaluwarsa)" in page and "hari lagi" not in page


def test_pages_render(client):
    nid = _node(client)
    for url in ("/", "/ui/add-node", f"/ui/nodes/{nid}", "/ui/dns", "/ui/certificates", "/ui/certificates/new",
                "/ui/certificates/cloudflare", "/ui/certificates/letsencrypt", "/ui/backup", "/ui/audit"):
        assert client.get(url, auth=ADMIN).status_code == 200, url


def _badges(client):
    nav = client.get("/ui/audit", auth=ADMIN).text.split("</nav>")[0]
    return "bermasalah</span>" in nav, "belum dikirim ke node</span>" in nav


def test_certificate_menu_badges(client):
    _node(client)
    assert _badges(client) == (False, False)
    with SessionLocal() as db:
        db.query(Route).update({"tls": True})
        c = Certificate(name="wild", cert_pem="x", key_pem="x", domains=["*.rs.local"], issuer="CA", fingerprint="f",
                        not_before=utcnow() - timedelta(days=1), not_after=utcnow() + timedelta(days=300),
                        chain_complete=True)
        db.add(c)
        db.commit()
        assert _badges(client) == (False, True)  # route a.rs.local belum punya sertifikat di node-nya
        c.nodes = list(db.scalars(select(Node)))
        db.commit()
        assert _badges(client) == (False, False)
        c.not_after = utcnow() - timedelta(days=1)
        db.commit()
        assert _badges(client) == (True, False)
        c.not_after = utcnow() + timedelta(days=300)
        db.add(AcmeOrder(domains=["b.rs.local"], status="error", last_error="gagal"))
        db.commit()
        assert _badges(client) == (True, False)


def test_new_routes_have_no_dns_unless_chosen(client):
    nid = _node(client)  # route label a.rs.local tanpa label dns
    client.post(f"/ui/nodes/{nid}/routes", auth=ADMIN,
                data={"name": "lis", "hostnames": "lis.rs.local", "target_url": "http://10.0.0.5"})
    client.post(f"/ui/nodes/{nid}/routes", auth=ADMIN,
                data={"name": "pacs", "hostnames": "pacs.rs.local", "target_url": "http://10.0.0.6", "dns_internal": "true"})
    routes = {r["name"]: r for r in client.get("/api/routes", auth=ADMIN).json()}
    assert [(n, r["dns_internal"], r["dns_public"], r["dns_private"]) for n, r in sorted(routes.items())] == [
        ("lis", False, False, False), ("pacs", True, False, False), ("web", False, False, False)]
    page = client.get(f"/ui/routes/{routes['lis']['id']}", auth=ADMIN).text
    assert 'name="dns_internal"' in page and 'name="dns_internal" value="true" checked' not in page


def test_landing_lists_only_managed_apps(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "node_dns_domain", "node.rs.local")
    nid = _node(client)  # a.rs.local tanpa DNS
    for name, extra in {
        "pacs": {"target_url": "http://10.0.0.6", "dns_internal": "true"},
        "web2": {"target_url": "http://10.0.0.7", "cf_target": "public"},
        "nodns": {"target_url": "http://10.0.0.8"},
        "mati": {"target_url": "http://10.0.0.9", "dns_internal": "true"},
        "saja": {"target_kind": "none", "dns_internal": "true"},
    }.items():
        client.post(f"/ui/nodes/{nid}/routes", data={"name": name, "hostnames": f"{name}.rs.local", **extra})
    with SessionLocal() as db:
        db.query(Route).filter_by(name="mati").update({"enabled": False})
        dns_sync.ensure_node_routes(db, get_settings())
        db.commit()
        assert {r.name for r in db.query(Route)} >= {"pacs", "web2", "nodns", "mati", "saja"}
        assert db.query(Route).filter_by(source="node").count() == 1
    client.post("/logout")
    page = client.get("/").text
    assert re.findall(r'class="name">([^<]+)<', page) == ["pacs.rs.local", "web2.rs.local"]
    assert "10.0.0." not in page and 'href="/login"' in page and "/ui/" not in page
