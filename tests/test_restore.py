"""Impor cadangan database lewat UI."""
import sqlite3

import pytest
from conftest import ADMIN, container, get_config, register, report

from app import backup
from app.certs import decrypt_key
from app.config import get_settings
from app.db import SessionLocal, engine
from app.models import AcmeOrder, AppSetting, AuditLog, Node


@pytest.fixture(autouse=True)
def folder(client, monkeypatch, tmp_path):
    # Seperti server lama yang dulu jalan tanpa CP_SECRET_KEY: kunci sesi tersimpan tanpa enkripsi dan tetap terbaca
    with SessionLocal() as s:
        row = s.get(AppSetting, "session_key")
        row.value = decrypt_key(row.value)
        s.commit()
    monkeypatch.setattr(backup, "_data_folder", lambda: tmp_path)
    return tmp_path


def upload(c, data):
    return c.post("/ui/backup/restore", files={"file": ("c.db.gz.enc", data)}, follow_redirects=False)


def names(client):
    return [n["name"] for n in client.get("/api/nodes", auth=ADMIN).json()]


def edited(sql):
    """Cadangan yang isinya diubah, mis. untuk meniru versi lain."""
    import gzip

    c = sqlite3.connect(":memory:")
    raw = bytearray(backup.open_backup(backup.create_backup()[1]))
    raw[18:20] = b"\x01\x01"
    c.deserialize(bytes(raw))
    c.executescript(sql)
    return backup._cipher().encrypt(gzip.compress(c.serialize()))


def test_restore_replaces_everything_and_agents_follow(client, folder):
    token = register(client, "vm-a")
    report(client, token, [container("app", {"control-plane.host": "lama.rs.local"})])
    old_config = get_config(client, token)
    _, data = backup.create_backup()
    report(client, token, [container("app", {"control-plane.host": "baru.rs.local"})])
    register(client, "vm-b")
    assert names(client) == ["vm-a", "vm-b"]

    r = upload(client, data)
    assert r.status_code == 303 and r.headers["location"] == "/?ok=restored"
    assert names(client) == ["vm-a"] and get_config(client, token) == old_config
    assert "Cadangan dipulihkan" in client.get("/?ok=restored").text  # sesi tetap berlaku
    with SessionLocal() as db:
        assert db.query(AuditLog).filter_by(action="backup.restore", actor="admin").count() == 1
    with sqlite3.connect(engine.url.database) as c:
        assert c.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert c.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    register(client, "vm-c")  # database tetap bisa ditulis

    safety, = folder.glob("sebelum-impor-*")
    assert safety.stat().st_mode & 0o777 == 0o600
    assert upload(client, safety.read_bytes()).status_code == 303
    assert names(client) == ["vm-a", "vm-b"]


def test_bad_files_change_nothing(client, folder, monkeypatch):
    register(client, "vm-a")
    _, data = backup.create_backup()
    newer = edited("ALTER TABLE nodes ADD COLUMN masa_depan TEXT")
    foreign = edited("DROP TABLE routes")
    bad_secret = edited("INSERT INTO app_settings VALUES ('x', 'enc:v1:rusak')")
    for body, message in [(b"", "belum dipilih"), (b"acak", "CP_SECRET_KEY berbeda"), (data[:-50], "CP_SECRET_KEY berbeda"),
                          (b"SQLite format 3\0", "sudah diekstrak"), (newer, "lebih baru"), (foreign, "bukan cadangan"),
                          (bad_secret, "tidak bisa dibaca")]:
        r = upload(client, body)
        assert r.status_code == 422 and message in r.text, message
    monkeypatch.setattr(get_settings(), "secret_key", "lain")
    assert "CP_SECRET_KEY berbeda" in upload(client, data).text
    monkeypatch.setattr(get_settings(), "secret_key", "")
    assert "Isi CP_SECRET_KEY" in client.get("/ui/backup").text and upload(client, data).status_code == 422
    assert names(client) == ["vm-a"] and not list(folder.iterdir())


def test_old_version_is_upgraded(client):
    register(client, "vm-a")
    old = edited("ALTER TABLE nodes DROP COLUMN claim_from; DROP TABLE hostname_owners")
    assert upload(client, old).status_code == 303
    with SessionLocal() as db:
        assert db.get(Node, 1).claim_from == ""
    assert client.get("/ui/dns").status_code == 200


def test_waits_for_running_certificate_request(client, db):
    _, data = backup.create_backup()
    db.add(AcmeOrder(domains=["a.rs.id"], status="running"))
    db.commit()
    assert "sedang diminta" in upload(client, data).text


def test_only_admin(client):
    _, data = backup.create_backup()
    client.post("/login", data={"username": "operator", "password": "secret-op"})
    assert client.get("/ui/backup").status_code == 403 and upload(client, data).status_code == 403
    assert "/ui/backup" not in client.get("/").text


def test_busy_database_is_reported(client, monkeypatch):
    _, data = backup.create_backup()
    monkeypatch.setattr(backup, "_BUSY_SECONDS", 0)
    lock = sqlite3.connect(engine.url.database, isolation_level=None)
    lock.execute("BEGIN IMMEDIATE")
    try:
        assert "sedang sibuk" in upload(client, data).text
    finally:
        lock.close()
    assert upload(client, data).status_code == 303
