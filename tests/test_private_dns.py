"""Tujuan record Cloudflare per route: tidak dibuat, private, atau publik."""
import sqlite3

from conftest import ADMIN, container, get_config, register, report
from sqlalchemy import create_engine, text

from app import db as app_db
from app.config import Settings
from app.dns.sync import desired_records
from app.traefik import PRIVATE_MIDDLEWARE

S = Settings(cloudflare_proxied_default=True)


def cf(db):
    db.expire_all()
    return {d.name: (d.content, d.proxied) for d in desired_records(db, S)["cloudflare"].values()}


def save(client, **data):
    r = client.post("/ui/routes/1", auth=ADMIN, follow_redirects=False, data={
        "rule": "Host(`app.rs.id`)", "container_name": "app", "enabled": "true", "dns_internal": "true", **data})
    assert r.status_code == 303 and "error" not in r.headers["location"]


def test_choose_target_in_ui(client, db):
    token = register(client)
    report(client, token, [container("app", {"control-plane.host": "app.rs.id"})], public_ip="203.0.113.5")
    assert cf(db) == {}

    save(client, cf_target="private", private_restrict="true", dns_proxied="true", middlewares="auth")
    assert cf(db) == {"app.rs.id": ("10.0.0.11", False)}  # IP private tidak pernah di-proxy
    http = get_config(client, token)["config"]["http"]
    assert http["routers"]["app"]["middlewares"] == [PRIVATE_MIDDLEWARE, "auth"]
    ranges = http["middlewares"][PRIVATE_MIDDLEWARE]["ipAllowList"]["sourceRange"]
    assert "100.64.0.0/10" in ranges and "192.168.0.0/16" in ranges and "0.0.0.0/0" not in ranges
    assert "Cloudflare private" in client.get("/ui/nodes/1", auth=ADMIN).text

    save(client, cf_target="private")  # pembatasan dimatikan admin
    assert "middlewares" not in get_config(client, token)["config"]["http"]["routers"]["app"]

    save(client, cf_target="public", private_restrict="true")
    assert cf(db) == {"app.rs.id": ("203.0.113.5", True)}
    assert "middlewares" not in get_config(client, token)["config"]["http"]["routers"]["app"]

    save(client, cf_target="none", private_restrict="true")
    assert cf(db) == {}


def test_builtin_middleware_cannot_be_replaced(client):
    token = register(client)
    report(client, token, [container("app", {"control-plane.host": "app.rs.id", "control-plane.dns.private": "true"})])
    client.put(f"/api/middlewares/{PRIVATE_MIDDLEWARE}", auth=ADMIN,
               json={"config": {"ipAllowList": {"sourceRange": ["0.0.0.0/0"]}}})
    mw = get_config(client, token)["config"]["http"]["middlewares"][PRIVATE_MIDDLEWARE]
    assert "0.0.0.0/0" not in mw["ipAllowList"]["sourceRange"]


def test_api_targets_are_exclusive(client, db):
    report(client, register(client), [container("app", {
        "control-plane.host": "app.rs.id", "control-plane.dns.private": "true", "control-plane.dns.public": "true"})],
        public_ip="203.0.113.5")
    assert cf(db) == {"app.rs.id": ("10.0.0.11", False)}
    assert client.patch("/api/routes/1", auth=ADMIN, json={"dns_public": True, "dns_private": True}).status_code == 422
    r = client.patch("/api/routes/1", auth=ADMIN, json={"dns_public": True}).json()
    assert r["dns_public"] and not r["dns_private"]
    r = client.patch("/api/routes/1", auth=ADMIN, json={"dns_private": True}).json()
    assert r["dns_private"] and not r["dns_public"]


def test_dns_page_explains_missing_request(client):
    report(client, register(client), [container("app", {"control-plane.host": "app.rs.id"})])
    from app import app_settings
    with app_db.SessionLocal() as s:
        app_settings.put(s, app_settings.CF_TOKEN, "t")
        app_settings.put(s, app_settings.CF_DNS_SYNC, "1")
        s.commit()
    assert "Belum ada route yang memintanya" in client.get("/ui/dns", auth=ADMIN).text
    save(client, cf_target="private")
    assert "Untuk route app" in client.get("/ui/dns", auth=ADMIN).text


def test_old_database_gets_new_columns(tmp_path, monkeypatch):
    path = tmp_path / "lama.db"
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE routes (id INTEGER PRIMARY KEY, dns_public BOOLEAN NOT NULL)")
        c.execute("INSERT INTO routes VALUES (1, 1)")
        c.execute("CREATE TABLE nodes (id INTEGER PRIMARY KEY, name VARCHAR(255) NOT NULL)")
        c.execute("INSERT INTO nodes VALUES (1, 'vm-a')")
    engine = create_engine(f"sqlite:///{path}")
    monkeypatch.setattr(app_db, "engine", engine)
    app_db.init_db()
    app_db.init_db()  # aman dijalankan berulang
    with engine.connect() as c:
        assert c.execute(text("SELECT dns_public, dns_private, private_restrict FROM routes")).one() == (1, 0, 1)
        assert c.execute(text("SELECT name, claim_token_hash, claim_from FROM nodes")).one() == ("vm-a", "", "")
