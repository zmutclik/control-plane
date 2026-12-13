"""Sertifikat milik sendiri: validasi, distribusi ke node, dan kerahasiaan private key."""
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conftest import ADMIN, approve_claim, container, get_config, register, report

from app.certs import CertError, covers, decrypt_key, encrypt_key, parse_certificate
from app.config import get_settings

APP = {"control-plane.host": "app.rs.id", "control-plane.port": "80"}


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(cn, issuer=None, sans=(), days=90, ca=False, age=200):
    """issuer: (cert, key) atau None untuk self-signed."""
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.UTC)
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(issuer[0].subject if issuer else _name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=age)).not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca, None), True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
    return b.sign(issuer[1] if issuer else key, hashes.SHA256()), key


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM).decode()


def key_pem(k, password=None):
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()


@pytest.fixture(scope="module")
def ca():
    root = issue("Root", ca=True)
    r3 = issue("Sub A", root, ca=True)
    r2 = issue("Sub B", r3, ca=True)
    return root, r3, r2


@pytest.fixture
def wild(ca):
    cert, key = issue("*.rs.id", ca[2], ["*.rs.id", "rs.id"])
    # urutan bundle sengaja dibalik dan memuat root
    return {"cert": pem(cert), "key": key_pem(key), "chain": "".join(pem(c[0]) for c in ca)}


def b(d):
    return d["cert"].encode(), d["key"].encode(), d["chain"].encode()


def test_wildcard_one_level():
    assert covers(["*.rs.id"], "App.rs.id")
    assert not covers(["*.rs.id"], "rs.id")
    assert not covers(["*.rs.id"], "a.b.rs.id")
    assert not covers(["*.rs.id"], "evilrs.id")


def test_chain_is_ordered_without_root(wild, ca):
    p = parse_certificate(*b(wild))
    assert p.domains == ["*.rs.id", "rs.id"] and p.chain_complete
    assert p.cert_pem == wild["cert"] + pem(ca[2][0]) + pem(ca[1][0])
    assert not parse_certificate(wild["cert"].encode(), wild["key"].encode()).chain_complete


def test_rejects_bad_input(wild, ca):
    cert, key = wild["cert"].encode(), wild["key"].encode()
    old, old_key = issue("x", ca[2], ["x.id"], days=-1)
    nosan, nosan_key = issue("x", ca[2])
    cases = [
        (cert, key_pem(ec.generate_private_key(ec.SECP256R1())).encode(), "tidak cocok"),
        (cert, b"ngawur", "tidak bisa dibaca"),
        (b"ngawur", key, "tidak bisa dibaca"),
        (pem(old).encode(), key_pem(old_key).encode(), "kedaluwarsa"),
        (pem(nosan).encode(), key_pem(nosan_key).encode(), "SAN"),
        (cert, key_pem(ec.generate_private_key(ec.SECP256R1()), b"pw").encode(), "password"),
    ]
    for c, k, msg in cases:
        with pytest.raises(CertError, match=msg):
            parse_certificate(c, k)


def test_key_encryption(monkeypatch):
    monkeypatch.setattr(get_settings(), "secret_key", "rahasia")
    stored = encrypt_key("KEY")
    assert "KEY" not in stored and decrypt_key(stored) == "KEY"
    monkeypatch.setattr(get_settings(), "secret_key", "lain")
    with pytest.raises(CertError):
        decrypt_key(stored)


def test_only_allowed_nodes_with_matching_route_get_key(client, wild):
    a, b_, c = register(client, "vm-a"), register(client, "vm-b"), register(client, "vm-c")
    report(client, a, [container("app", APP)])
    report(client, b_, [container("app", APP)])
    report(client, c, [container("lain", {"control-plane.host": "lain.org", "control-plane.port": "80"})])
    r = client.put("/api/certificates/wild", auth=ADMIN, json={**wild, "nodes": [1, 3]})
    assert r.status_code == 200, r.text
    assert "PRIVATE KEY" not in r.text and r.json()["node_names"] == ["vm-a", "vm-c"]

    got = get_config(client, a)["config"]["tls"]["certificates"]
    assert got[0]["keyFile"] == wild["key"]
    assert "tls" not in get_config(client, b_)["config"]   # tidak diizinkan
    assert "tls" not in get_config(client, c)["config"]    # diizinkan tetapi tidak ada route yang cocok

    # private key tidak bocor lewat API, UI, atau audit
    for url in ("/api/nodes/1/config", "/api/certificates", "/api/audit", "/ui/nodes/1", "/ui/certificates",
                "/ui/certificates/1", "/ui/routes/1", "/ui/audit"):
        r = client.get(url, auth=ADMIN)
        assert r.status_code == 200 and "BEGIN PRIVATE KEY" not in r.text, url

    assert client.delete("/api/certificates/wild", auth=ADMIN).status_code == 200
    assert "tls" not in get_config(client, a)["config"]


def test_reregister_revokes_key(client, wild):
    report(client, register(client, "vm-a"), [container("app", APP)])
    client.put("/api/certificates/wild", auth=ADMIN, json={**wild, "nodes": [1]})
    intruder = register(client, "vm-a")
    approve_claim(client)
    assert "tls" not in get_config(client, intruder)["config"]
    assert client.get("/api/certificates", auth=ADMIN).json()[0]["node_names"] == []


def test_own_certificate_replaces_resolver(client, wild, monkeypatch):
    monkeypatch.setattr(get_settings(), "default_cert_resolver", "letsencrypt")
    t = register(client, "vm-a")
    report(client, t, [container("app", APP), container("mix", {
        "control-plane.host": "mix.rs.id,mix.org", "control-plane.port": "80"})])
    client.put("/api/certificates/wild", auth=ADMIN, json={**wild, "nodes": [1]})
    routers = get_config(client, t)["config"]["http"]["routers"]
    assert routers["app"]["tls"] == {}
    assert routers["mix"]["tls"] == {"certResolver": "letsencrypt"}  # mix.org belum tercakup


def test_ui_upload_renew_and_errors(client, wild, ca):
    t = register(client, "vm-a")
    report(client, t, [container("app", APP)])
    files = {"cert_file": ("d.crt", wild["cert"]), "chain_file": ("d.ca-bundle", wild["chain"])}
    r = client.post("/ui/certificates/new", auth=ADMIN, data={"name": "w", "nodes": "1", "key_text": "salah"}, files=files)
    assert r.status_code == 422 and "Private key tidak bisa dibaca" in r.text
    r = client.post("/ui/certificates/new", auth=ADMIN, data={"name": "w", "nodes": "1"},
                    files={**files, "key_file": ("d.key", wild["key"])}, follow_redirects=False)
    assert r.status_code == 303, r.text
    old = get_config(client, t)

    cert, key = issue("*.rs.id", ca[2], ["*.rs.id"], days=10)
    r = client.post("/ui/certificates/1", auth=ADMIN, follow_redirects=False,
                    data={"nodes": "1", "cert_text": pem(cert), "key_text": key_pem(key)})
    assert r.status_code == 303
    assert get_config(client, t)["hash"] != old["hash"]
    assert "habis dalam" in client.get("/", auth=ADMIN).text

    # hanya mengubah node: file lama dipertahankan
    assert client.post("/ui/certificates/1", auth=ADMIN, data={}, follow_redirects=False).status_code == 303
    assert "tls" not in get_config(client, t)["config"]
    assert len(client.get("/api/certificates", auth=ADMIN).json()) == 1
