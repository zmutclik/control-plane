"""Cloudflare dari UI dan sertifikat Let's Encrypt (CA dan Cloudflare ditiru)."""
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from conftest import ADMIN, approve_claim, container, get_config, register, report
from test_certs import APP, issue, key_pem, pem

from app import acme_worker, app_settings
from app.acme_client import AcmeError
from app.config import get_settings
from app.db import SessionLocal
from app.dns.cloudflare import CloudflareProvider
from app.dns.sync import build_providers
from app.models import AcmeOrder, AppSetting, Certificate, utcnow
from app.web import routes


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(routes, "_check_cloudflare", lambda token: ["rs.id"])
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
    assert post(client, "/ui/certificates/cloudflare", token="tok-rahasia").status_code == 303
    r = post(client, "/ui/certificates/letsencrypt", **{"domains": "*.rs.id, rs.id", "agree": "true", "nodes": "1", **kw})
    assert r.status_code == 303, r.text


def test_token_is_encrypted_hidden_and_not_used_for_dns(client, db):
    assert post(client, "/ui/certificates/cloudflare", token="tok-rahasia").status_code == 303
    assert "tok-rahasia" not in db.get(AppSetting, app_settings.CF_TOKEN).value
    for url in ("/ui/certificates", "/ui/certificates/cloudflare", "/ui/audit", "/ui/dns"):
        assert "tok-rahasia" not in client.get(url, auth=ADMIN).text
    # menyimpan token untuk sertifikat tidak boleh diam-diam mengubah DNS publik
    assert build_providers(get_settings(), db) == []
    post(client, "/ui/certificates/cloudflare", dns_sync_on="true")
    db.expire_all()
    assert [p.name for p in build_providers(get_settings(), db)] == ["cloudflare"]
    post(client, "/ui/certificates/cloudflare/delete")
    db.expire_all()
    assert build_providers(get_settings(), db) == []


def test_bad_token_not_saved(client, db, monkeypatch):
    def fail(_):
        raise RuntimeError("Invalid API Token")
    monkeypatch.setattr(routes, "_check_cloudflare", fail)
    r = post(client, "/ui/certificates/cloudflare", token="salah")
    assert r.status_code == 422 and "Invalid API Token" in r.text
    assert db.get(AppSetting, app_settings.CF_TOKEN) is None


def test_request_validation(client):
    url = "/ui/certificates/letsencrypt"
    assert "belum diatur" in post(client, url, domains="a.rs.id", agree="true").text
    post(client, "/ui/certificates/cloudflare", token="t")
    assert "belum disetujui" in post(client, url, domains="a.rs.id").text
    assert "bukan nama domain" in post(client, url, domains="https://a.rs.id", agree="true").text
    assert "tidak bisa mengelola" in post(client, url, domains="a.lain.org", agree="true").text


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


def test_dns_page_distinguishes_connected_from_missing(client):
    report(client, register(client, "vm-a"), [container("app", {**APP, "control-plane.dns.public": "true"})])
    assert "Hubungkan Cloudflare" in client.get("/ui/dns", auth=ADMIN).text
    post(client, "/ui/certificates/cloudflare", token="t")
    page = client.get("/ui/dns", auth=ADMIN).text
    assert "Token sudah terhubung" in page and "Hubungkan Cloudflare" not in page
    post(client, "/ui/certificates/cloudflare", dns_sync_on="true")
    assert "Belum dibuat untuk app" in client.get("/ui/dns", auth=ADMIN).text


def test_cloudflare_page_shows_token_saved_and_dns_state(client):
    url = "/ui/certificates/cloudflare"
    page = client.get(url, auth=ADMIN).text
    assert "Belum diatur" in page and "Cara membuat token" in page and "Ganti token" not in page
    post(client, url, token="t")
    page = client.get(url, auth=ADMIN).text
    assert "Token tersimpan" in page and "Ganti token" in page and ">Mati<" in page
    assert "DNS mati" in client.get("/ui/dns", auth=ADMIN).text
    post(client, url, dns_sync_on="true")
    assert ">Menyala<" in client.get(url, auth=ADMIN).text
    assert "DNS menyala" in client.get("/ui/dns", auth=ADMIN).text
