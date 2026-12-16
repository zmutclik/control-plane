"""Token Cloudflare dari env dan sertifikat Let's Encrypt (CA dan Cloudflare ditiru)."""
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from conftest import ADMIN, approve_claim, container, get_config, register, report
from test_certs import APP, issue, key_pem, pem

from app import acme_worker, app_settings, backup
from app.acme_client import AcmeError
from app.config import get_settings
from app.db import SessionLocal
from app.dns import cloudflare
from app.dns.cloudflare import CloudflareProvider, check_permissions
from app.dns.sync import build_providers
from app.main import app
from app.models import AcmeOrder, AppSetting, Certificate, utcnow


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(cloudflare, "token_zones", lambda token: ["rs.id"])
    monkeypatch.setattr(cloudflare, "check_permissions", lambda token, account="": [
        {"name": "Zone > DNS > Edit", "why": "Record DNS", "ok": True, "detail": "Semua domain", "optional": False},
        {"name": "Account > Cloudflare Tunnel > Edit", "why": "Tunnel (boleh tidak ada)", "ok": False, "detail": "", "optional": True}])
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "tok-rahasia")
    monkeypatch.setattr(acme_worker._trigger, "set", lambda: None)  # worker dijalankan manual di tes
    monkeypatch.setattr(get_settings(), "secret_key", "rahasia")


def post(client, url, **data):
    return client.post(url, auth=ADMIN, data=data, follow_redirects=False)


def ca(days=90):
    def obtain(domains, dns, **kw):
        root = issue("Root", ca=True)
        sub = issue("LE", root, ca=True)
        cert, key = issue(domains[0], sub, domains, days=days, age=0)
        return pem(cert) + pem(sub[0]), key_pem(key)
    return obtain


def request_cert(client, **kw):
    r = post(client, "/ui/certificates/letsencrypt", **{"domains": "*.rs.id, rs.id", "agree": "true", "nodes": "1", **kw})
    assert r.status_code == 303, r.text


def test_token_only_from_env_and_never_shown(client, monkeypatch):
    for url in ("/ui/certificates", "/ui/certificates/cloudflare", "/ui/certificates/letsencrypt", "/ui/audit", "/ui/dns"):
        assert "tok-rahasia" not in client.get(url).text
    assert post(client, "/ui/certificates/cloudflare", token="x").status_code == 422  # tidak ada lagi form token
    assert [p.name for p in build_providers(get_settings())] == ["cloudflare"]
    monkeypatch.setattr(get_settings(), "cloudflare_dns_sync", False)
    assert build_providers(get_settings()) == []


def _old_token(db):
    app_settings.put(db, "cloudflare_token", "tok-lama", secret=True)
    app_settings.put(db, "cloudflare_zones", '["rs.id"]')
    app_settings.put(db, "cloudflare_dns_sync", "1")
    db.commit()


def _old_rows(db):
    db.expire_all()
    return list(db.scalars(select(AppSetting.key).where(AppSetting.key.like("cloudflare%"))))


def test_old_token_purged_on_start(db, monkeypatch):
    _old_token(db)
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "")
    with TestClient(app):
        assert len(_old_rows(db)) == 3  # env belum diisi: jangan hilangkan satu-satunya salinan
        assert build_providers(get_settings()) == []
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "t")
    with TestClient(app):
        assert _old_rows(db) == []


def test_old_token_purged_after_restore(client, db, monkeypatch, tmp_path):
    monkeypatch.setattr(backup, "_data_folder", lambda: tmp_path)
    _old_token(db)
    data = backup.create_backup()[1]
    db.close()
    backup.restore_backup(data, "admin")
    assert _old_rows(db) == []


def test_bad_token_is_reported(client, db, monkeypatch):
    def fail(_):
        raise RuntimeError("Invalid API Token")
    monkeypatch.setattr(cloudflare, "token_zones", fail)
    for url in ("/ui/certificates/cloudflare", "/ui/certificates/letsencrypt"):
        r = client.get(url)
        assert r.status_code == 200 and "Invalid API Token" in r.text
    r = post(client, "/ui/certificates/letsencrypt", domains="a.rs.id", agree="true")
    assert r.status_code == 422 and "Invalid API Token" in r.text
    assert db.get(AcmeOrder, 1) is None


def test_request_validation(client, monkeypatch):
    url = "/ui/certificates/letsencrypt"
    assert "belum disetujui" in post(client, url, domains="a.rs.id").text
    assert "bukan nama domain" in post(client, url, domains="https://a.rs.id", agree="true").text
    assert "tidak bisa mengelola" in post(client, url, domains="a.lain.org", agree="true").text
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "")
    r = post(client, url, domains="a.rs.id", agree="true")
    assert r.status_code == 422 and "belum terhubung" in r.text


def test_issue_deliver_and_renew(client, db):
    t = register(client, "vm-a")
    report(client, t, [container("app", APP)])
    request_cert(client)
    assert "Sedang diminta" in client.get("/ui/certificates", auth=ADMIN).text

    acme_worker.process(SessionLocal, 1, ca())
    first = get_config(client, t)["config"]["tls"]["certificates"][0]
    order = db.get(AcmeOrder, 1)
    assert order.status == "issued" and order.certificate.name == "wildcard.rs.id"
    assert utcnow() + timedelta(days=58) < order.next_attempt < utcnow() + timedelta(days=61)

    acme_worker.process(SessionLocal, 1, ca(120))
    assert get_config(client, t)["config"]["tls"]["certificates"][0] != first
    assert len(list(db.scalars(select(Certificate)))) == 1

    page = client.get("/ui/certificates/1", auth=ADMIN)
    assert page.status_code == 200 and "Diperpanjang otomatis" in page.text
    r = post(client, "/ui/certificates/1", cert_text="x", key_text="y")
    assert r.status_code == 422 and "diperpanjang otomatis" in r.text

    assert post(client, "/ui/certificates/1/delete").status_code == 303
    db.expire_all()
    assert db.get(AcmeOrder, 1) is None


def test_failure_backs_off_and_keeps_old_certificate(client, db):
    t = register(client, "vm-a")
    report(client, t, [container("app", APP)])
    request_cert(client)

    def fail(*a, **k):
        raise AcmeError("Verifikasi domain ditolak.")
    for _ in range(2):
        acme_worker.process(SessionLocal, 1, fail)
    order = db.get(AcmeOrder, 1)
    assert order.status == "error" and order.next_attempt > utcnow() + timedelta(minutes=110)
    assert "Verifikasi domain ditolak." in client.get("/ui/certificates", auth=ADMIN).text

    acme_worker.process(SessionLocal, 1, ca())
    acme_worker.process(SessionLocal, 1, fail)
    assert "tls" in get_config(client, t)["config"]  # gagal memperpanjang tidak mencabut yang lama


def test_reregistered_node_not_in_pending_order(client, db):
    report(client, register(client, "vm-a"), [container("app", APP)])
    request_cert(client)
    intruder = register(client, "vm-a")
    approve_claim(client)
    acme_worker.process(SessionLocal, 1, ca())
    assert "tls" not in get_config(client, intruder)["config"]


def test_cloudflare_txt_record():
    seen = []

    def handler(req):
        seen.append((req.method, req.url.path, req.content.decode()))
        if req.url.path.endswith("/zones"):
            return httpx.Response(200, json={"success": True, "result": [{"name": "rs.id", "id": "z1"}]})
        return httpx.Response(200, json={"success": True, "result": {"id": "r1"}})
    cf = CloudflareProvider("t", client=httpx.Client(transport=httpx.MockTransport(handler), base_url="https://cf/v4"))
    rid = cf.create_txt("_acme-challenge.rs.id", "abc")
    cf.delete_txt("_acme-challenge.rs.id", rid)
    assert '"TXT"' in seen[1][2] and "abc" in seen[1][2]
    assert seen[2][:2] == ("DELETE", "/v4/zones/z1/dns_records/r1")


def test_pages_show_token_and_dns_state(client, monkeypatch):
    report(client, register(client, "vm-a"), [container("app", {**APP, "control-plane.dns.public": "true"})])
    url = "/ui/certificates/cloudflare"
    page = client.get(url).text
    assert "Terhubung" in page and "rs.id" in page and ">Aktif<" in page
    assert "Izin token" in page and "Zone &gt; DNS &gt; Edit" in page and 'class="st warn">Kurang' in page
    assert "Belum dibuat untuk app" in client.get("/ui/dns").text

    monkeypatch.setattr(get_settings(), "cloudflare_dns_sync", False)
    assert ">Mati<" in client.get(url).text
    page = client.get("/ui/dns").text
    assert ">Mati<" in page and "Hubungkan Cloudflare" not in page

    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "")
    page = client.get(url).text
    assert "Belum diatur" in page and "Cara menghubungkan" in page
    assert "Hubungkan Cloudflare" in client.get("/ui/dns").text


def test_check_permissions_without_changing_anything():
    """Izin tulis dicoba ke id yang tidak ada: 403 berarti kurang, 404 berarti ada."""
    seen = []

    def handler(req):
        path = req.url.path
        seen.append((req.method, path))
        if path.endswith("/zones"):
            return httpx.Response(200, json={"success": True, "result": [{"name": "rs.id", "id": "z1"}, {"name": "b.id", "id": "z2"}]})
        if path == "/v4/graphql":
            return httpx.Response(200, json={"data": None, "errors": [{"message": "not authorized"}]})
        if path.endswith("/accounts"):
            return httpx.Response(200, json={"success": True, "result": [{"id": "acc"}]})
        if "/z2/" in path and req.method == "PUT":
            return httpx.Response(403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
        if "cfd_tunnel" in path:
            return httpx.Response(404, json={"success": False, "errors": [{"code": 1002, "message": "tunnel not found"}]})
        if req.method == "PUT":
            return httpx.Response(404, json={"success": False, "errors": [{"code": 81044, "message": "Record does not exist."}]})
        return httpx.Response(200, json={"success": True, "result": []})

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://cf/v4")
    got = {p["name"]: p for p in check_permissions("tok-cek", client=client)}
    assert got["Zone > Zone > Read"]["ok"]
    assert got["Zone > DNS > Edit"]["ok"] is False and "b.id" in got["Zone > DNS > Edit"]["detail"]
    assert got["Zone > Analytics > Read"]["ok"] is False and got["Zone > Analytics > Read"]["optional"]
    assert got["Account > Cloudflare Tunnel > Edit"]["ok"]
    assert {m for m, p in seen if p != "/v4/graphql"} <= {"GET", "PUT"}
    assert all(p.endswith(("/" + "0" * 32, "-000000000000/configurations")) for m, p in seen if m == "PUT")
