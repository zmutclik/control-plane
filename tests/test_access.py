"""Daftar akses: IP yang diizinkan, login basic auth, Satisfy Any/All, dan Pass Auth to Upstream."""
import subprocess

import pytest

from app.access import apr1
from app.models import AccessList
from conftest import ADMIN, container, get_config, register, report

APP = {"control-plane.host": "app.rs.local", "control-plane.port": "80"}


def _setup(client):
    token = register(client)
    report(client, token, [container("app", APP)])
    rid = client.get("/api/routes", auth=ADMIN).json()[0]["id"]
    return token, rid


def _save(client, url="/ui/access/new", **form):
    data = {"name": "kantor", "satisfy": "all", "allow": [], "user_name": [], "user_pass": [], "user_orig": [], **form}
    return client.post(url, data=data, follow_redirects=False)


def _http(client, token):
    return get_config(client, token)["config"]["http"]


def test_apr1_matches_openssl():
    assert apr1("rahasia kuat", "abcd1234") == "$apr1$abcd1234$BMfkXKTIDWkW73mQT8rcQ1"
    try:
        out = subprocess.run(["openssl", "passwd", "-apr1", "-salt", "Xy.9/z", "p@ss word"],
                             capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("openssl tidak tersedia")
    assert apr1("p@ss word", "Xy.9/z") == out


def test_ip_only_and_deny_rest(client, db):
    token, rid = _setup(client)
    assert _save(client, allow=["10.0.0.5/8", "192.168.1.7", "10.0.0.0/8", ""]).status_code == 303
    acl = db.query(AccessList).one()
    assert acl.allow == ["10.0.0.0/8", "192.168.1.7"]  # dibakukan, duplikat dan baris kosong dibuang

    before = get_config(client, token)["hash"]
    assert client.post(f"/ui/routes/{rid}", data={"rule": "Host(`app.rs.local`)", "container_name": "app",
                       "enabled": "true", "tls": "true", "access_list_id": str(acl.id)}).status_code == 200
    http = _http(client, token)
    name = f"cp-access-{acl.id}-ip"
    assert http["routers"]["app"]["middlewares"] == [name]
    assert http["middlewares"][name] == {"ipAllowList": {"sourceRange": ["10.0.0.0/8", "192.168.1.7"]}}
    assert get_config(client, token)["hash"] != before
    assert client.get("/api/routes", auth=ADMIN).json()[0]["access_list_id"] == acl.id


def test_satisfy_all_chains_ip_and_login(client, db):
    token, rid = _setup(client)
    _save(client, allow=["10.0.0.0/8"], user_name=["budi"], user_pass=["rahasia"], user_orig=[""])
    acl = db.query(AccessList).one()
    assert acl.users[0]["hash"].startswith("$apr1$") and "rahasia" not in str(acl.users)
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": acl.id, "middlewares": ["sec"]})
    http = _http(client, token)
    assert http["routers"]["app"]["middlewares"] == [f"cp-access-{acl.id}-ip", f"cp-access-{acl.id}-auth", "sec"]
    auth = http["middlewares"][f"cp-access-{acl.id}-auth"]["basicAuth"]
    assert auth["users"] == [f"budi:{acl.users[0]['hash']}"]
    assert auth["removeHeader"] is True  # login tidak diteruskan ke aplikasi
    assert set(http["routers"]) == {"app"}


def test_satisfy_any_uses_two_routers(client, db):
    token, rid = _setup(client)
    _save(client, satisfy="any", pass_auth="true", allow=["10.0.0.0/8", "fd00::/8"],
          user_name=["budi"], user_pass=["rahasia"], user_orig=[""])
    acl = db.query(AccessList).one()
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": acl.id, "dns_private": True})
    routers = _http(client, token)["routers"]
    ip, login = routers["app"], routers["app-cp-auth"]
    assert ip["rule"] == "(Host(`app.rs.local`)) && (ClientIP(`10.0.0.0/8`) || ClientIP(`fd00::/8`))"
    assert ip["middlewares"] == ["cp-private-only"]  # IP yang diizinkan tidak perlu login
    assert login["rule"] == "Host(`app.rs.local`)"
    assert login["middlewares"] == ["cp-private-only", f"cp-access-{acl.id}-auth"]
    assert login["service"] == ip["service"] == "app" and login["tls"] == ip["tls"]
    assert "removeHeader" not in _http(client, token)["middlewares"][f"cp-access-{acl.id}-auth"]["basicAuth"]

    # prioritas manual: router IP tetap menang dari router login
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"priority": 10})
    routers = _http(client, token)["routers"]
    assert routers["app"]["priority"] == 11 and routers["app-cp-auth"]["priority"] == 10


def test_satisfy_any_with_ip_only_is_plain_allow_list(client, db):
    token, rid = _setup(client)
    _save(client, satisfy="any", allow=["10.0.0.0/8"])
    acl = db.query(AccessList).one()
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": acl.id})
    routers = _http(client, token)["routers"]
    assert set(routers) == {"app"} and routers["app"]["middlewares"] == [f"cp-access-{acl.id}-ip"]


def test_edit_keeps_password_and_updates_nodes(client, db):
    token, rid = _setup(client)
    _save(client, user_name=["budi", "ani"], user_pass=["satu", "dua"], user_orig=["", ""])
    acl = db.query(AccessList).one()
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": acl.id})
    old = {u["username"]: u["hash"] for u in acl.users}
    before = get_config(client, token)["hash"]

    # budi diganti nama tanpa ganti password, ani dihapus, citra ditambah
    r = _save(client, f"/ui/access/{acl.id}", user_name=["budiman", "citra"], user_pass=["", "tiga"], user_orig=["budi", ""])
    assert r.status_code == 303
    db.expire_all()
    acl = db.get(AccessList, acl.id)
    assert acl.usernames == ["budiman", "citra"] and acl.users[0]["hash"] == old["budi"]
    assert get_config(client, token)["hash"] != before

    page = client.get(f"/ui/access/{acl.id}").text
    assert "budiman" in page and old["budi"] not in page  # hash tidak pernah tampil


@pytest.mark.parametrize("form, msg", [
    ({}, "paling sedikit satu"),
    ({"allow": ["10.0.0.300"]}, "bukan IP atau subnet"),
    ({"user_name": ["budi"], "user_pass": [""], "user_orig": [""]}, "Isi password untuk budi"),
    ({"user_name": ["bu di"], "user_pass": ["x"], "user_orig": [""]}, "Nama pengguna"),
    ({"name": "{{x}}", "allow": ["10.0.0.1"]}, "Nama hanya boleh"),
])
def test_rejects_bad_input(client, db, form, msg):
    r = _save(client, **form)
    assert r.status_code == 422 and msg in r.text
    assert db.query(AccessList).count() == 0


def test_password_not_sent_back_on_error(client):
    r = _save(client, user_name=["budi", "budi"], user_pass=["rahasia-sekali", "x"], user_orig=["", ""])
    assert r.status_code == 422 and "dipakai dua kali" in r.text and "rahasia-sekali" not in r.text


def test_cannot_delete_while_used(client, db):
    _, rid = _setup(client)
    _save(client, allow=["10.0.0.1"])
    acl = db.query(AccessList).one()
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": acl.id})
    r = client.post(f"/ui/access/{acl.id}/delete", follow_redirects=False)
    assert r.status_code == 422 and "Masih dipakai route vm-b/app" in r.text
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": None})
    assert client.post(f"/ui/access/{acl.id}/delete", follow_redirects=False).status_code == 303
    db.expire_all()
    assert db.query(AccessList).count() == 0


def test_unknown_access_list_rejected(client):
    _, rid = _setup(client)
    assert client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": 999}).status_code == 404


def test_reset_label_route_drops_access_list(client, db):
    token, rid = _setup(client)
    _save(client, allow=["10.0.0.1"])
    acl = db.query(AccessList).one()
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"access_list_id": acl.id})
    client.post(f"/api/routes/{rid}/reset", auth=ADMIN)
    report(client, token, [container("app", APP)])
    assert "middlewares" not in _http(client, token)["routers"]["app"]


def test_operator_can_pick_but_not_edit(client, anon, db):
    _, rid = _setup(client)
    _save(client, allow=["10.0.0.1"])
    acl = db.query(AccessList).one()
    client.post("/logout")
    assert anon.post("/login", data={"username": "operator", "password": "secret-op"}, follow_redirects=False).status_code == 303
    assert anon.get("/ui/access").status_code == 200 and anon.get(f"/ui/access/{acl.id}").status_code == 200
    assert _save(anon, f"/ui/access/{acl.id}", allow=["0.0.0.0/0"]).status_code == 403
    r = anon.post(f"/ui/routes/{rid}", data={"rule": "Host(`app.rs.local`)", "container_name": "app",
                  "enabled": "true", "access_list_id": str(acl.id)}, follow_redirects=False)
    assert r.status_code == 303


def test_api_lists_without_hashes(client):
    _save(client, user_name=["budi"], user_pass=["rahasia"], user_orig=[""])
    out = client.get("/api/access-lists", auth=ADMIN).json()
    assert out == [{"id": out[0]["id"], "name": "kantor", "satisfy_any": False, "pass_auth": False,
                    "usernames": ["budi"], "allow": []}]


def test_pages_render(client, db):
    _, rid = _setup(client)
    assert "Belum ada daftar akses" in client.get("/ui/access").text
    _save(client, allow=["10.0.0.1"])
    acl = db.query(AccessList).one()
    assert "kantor" in client.get("/ui/access").text
    assert client.get("/ui/access/new").status_code == 200
    assert f'<option value="{acl.id}"' in client.get(f"/ui/routes/{rid}").text
