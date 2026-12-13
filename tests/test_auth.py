import time

import pytest

from app import auth
from app.api import admin
from app.config import get_settings
from app.web import routes as web
from conftest import ADMIN, container, register, report

OPERATOR = ("operator", "secret-op")


def login(c, user, password, next="/"):
    return c.post("/login", data={"username": user, "password": password, "next": next}, follow_redirects=False)


@pytest.fixture
def operator(anon):
    assert login(anon, *OPERATOR).status_code == 303
    return anon


def test_login_and_logout(anon):
    r = anon.get("/ui/dns?ok=dns", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/ui/dns%3Fok%3Ddns"
    assert "www-authenticate" not in anon.get("/api/nodes").headers  # tidak memunculkan kotak login browser
    assert 'action="/login"' in anon.get("/login").text and "Keluar" not in anon.get("/login").text

    r = login(anon, "admin", "salah")
    assert r.status_code == 401 and "password salah" in r.text and "set-cookie" not in r.headers
    r = login(anon, *ADMIN, next="/ui/dns")
    cookie = r.headers["set-cookie"].lower()
    assert r.headers["location"] == "/ui/dns" and "httponly" in cookie and "samesite=lax" in cookie
    assert "Keluar" in anon.get("/").text and anon.get("/api/nodes").status_code == 200

    anon.post("/logout")
    assert anon.get("/", follow_redirects=False).status_code == 303


def test_ui_needs_form_login_but_api_accepts_basic(anon):
    assert anon.get("/", auth=ADMIN, follow_redirects=False).status_code == 303
    assert anon.get("/api/nodes", auth=ADMIN).status_code == 200
    assert anon.get("/api/nodes", auth=OPERATOR).status_code == 200
    assert anon.get("/api/nodes", auth=("admin", "salah")).status_code == 401


@pytest.mark.parametrize("url", ["https://jahat.example", "//jahat.example", "/\\jahat.example", "/\t/jahat.example"])
def test_next_stays_on_this_site(anon, url):
    assert login(anon, *ADMIN, next=url).headers["location"] == "/"


def test_empty_password_disables_account(anon, monkeypatch):
    monkeypatch.setattr(get_settings(), "operator_password", "")
    assert login(anon, "operator", "").status_code == 401
    assert login(anon, "lain", "").status_code == 401
    assert anon.get("/api/nodes", auth=("operator", "")).status_code == 401


def test_session_is_signed_expires_and_follows_password(anon, db, monkeypatch):
    good = auth.new_session(db, auth.Principal("operator"))
    assert auth.read_session(db, good).username == "operator"
    _, expires, sig = good.split(".")
    for bad in (None, "", "a.b", f"admin.{expires}.{sig}", f"operator.{int(expires) + 1}.{sig}", f"operator.{expires}.é"):
        assert auth.read_session(db, bad) is None, bad

    now = time.time()
    monkeypatch.setattr(auth.time, "time", lambda: now + auth.SESSION_SECONDS + 5)
    assert auth.read_session(db, good) is None
    monkeypatch.undo()
    monkeypatch.setattr(get_settings(), "operator_password", "password-baru")
    assert auth.read_session(db, good) is None


# Semua endpoint pengubah yang boleh dipakai operator. Yang lain, termasuk yang baru, harus menolaknya.
OPERATOR_WRITES = {
    "/ui/nodes/{node_id}/expose", "/ui/nodes/{node_id}/routes", "/ui/routes/{route_id}", "/ui/routes/{route_id}/delete",
    "/ui/routes/{route_id}/reset", "/ui/dns/sync", "/api/routes", "/api/routes/{route_id}", "/api/routes/{route_id}/reset",
    "/api/dns/sync",
}


def test_operator_write_access(operator):
    seen = set()
    for route in admin.router.routes + web.router.routes:
        for method in route.methods - {"GET", "HEAD", "OPTIONS"}:
            url = route.path
            for p in route.param_convertors:
                url = url.replace("{%s}" % p, "1")
            code = operator.request(method, url, follow_redirects=False).status_code
            assert (code != 403) == (route.path in OPERATOR_WRITES), (method, route.path, code)
            seen.add(route.path)
    assert OPERATOR_WRITES <= seen and len(seen) > len(OPERATOR_WRITES)


def test_operator_pages(operator):
    token = register(operator)
    report(operator, token, [container("whoami", {"control-plane.host": "w.rs.local"}, ports=[{"private": 80}])])
    for url in ["/", "/ui/nodes/1", "/ui/routes/1", "/ui/dns", "/ui/audit", "/ui/certificates"]:
        page = operator.get(url)
        assert page.status_code == 200 and "class=operator" in page.text, url
    operator.post("/ui/routes/1", data={"rule": "Host(`x.rs.local`)", "container_name": "whoami", "entrypoints": "websecure"})
    assert operator.get("/api/audit").json()[0]["actor"] == "operator"


def test_cross_site_form_rejected(client):
    for origin in ("https://jahat.example", "null"):
        assert client.post("/ui/dns/sync", headers={"Origin": origin}).status_code == 403
        assert client.post("/login", headers={"Origin": origin}).status_code == 403
    assert client.post("/ui/dns/sync", headers={"Origin": "http://testserver"}, follow_redirects=False).status_code == 303
