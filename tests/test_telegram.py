"""Bot Telegram dan cadangan database, dengan API Telegram tiruan."""
import json
import logging
import sqlite3
from datetime import timedelta

import httpx
import pytest
from conftest import container, register, report

from app import app_settings, backup
from app.config import Settings, get_settings
from app.db import SessionLocal
from app.models import Node, utcnow
from app.telegram import _LAST_BACKUP, TelegramBot

TOKEN = "123:RAHASIA"


@pytest.fixture
def secret(monkeypatch):
    monkeypatch.setattr(get_settings(), "secret_key", "kunci")


class Telegram:
    """Mencatat panggilan (method, isi). `fail` = method yang dibuat gagal."""

    def __init__(self):
        self.calls, self.fail, self.updates = [], set(), []

    def __call__(self, req):
        method = req.url.path.rsplit("/", 1)[1]
        self.calls.append((method, req.content))
        if method in self.fail:
            return httpx.Response(400, json={"ok": False, "description": "ditolak"})
        return httpx.Response(200, json={"ok": True, "result": self.updates if method == "getUpdates" else True})

    def texts(self):
        return [json.loads(c)["text"] for m, c in self.calls if m == "sendMessage"]

    def count(self, method):
        return sum(m == method for m, _ in self.calls)


@pytest.fixture
def tg():
    return Telegram()


@pytest.fixture
def bot(tg):
    s = Settings(telegram_bot_token=TOKEN, telegram_chat_id="42, 43")
    return TelegramBot(SessionLocal, s, httpx.Client(transport=httpx.MockTransport(tg)))


def say(bot, text, chat=42):
    bot.handle({"update_id": 1, "message": {"chat": {"id": chat}, "text": text}})


def test_status_and_node(client, db, bot, tg):
    report(client, register(client, "vm-a"), [container("app", {"control-plane.host": "app.rs.local"})])
    report(client, register(client, "vm-b"), [container("mati", {"control-plane.host": "m.rs.local"}, state="exited")])
    db.get(Node, 1).last_seen = utcnow() - timedelta(hours=2)
    db.commit()
    say(bot, "/status@nama_bot")
    say(bot, "/node")
    say(bot, "/apa")
    status, node, help_ = tg.texts()
    assert "Node: 1 dari 2 online, offline: vm-a" in status and "Route bermasalah: 1" in status
    assert "Cadangan terakhir: belum pernah" in status
    assert "vm-a: OFFLINE" in node and "lapor 2 jam lalu" in node and "mati: Container tidak jalan" in node
    assert "/backup" in help_


def test_other_chats_get_nothing(client, bot, tg, secret):
    for text in ("/status", "/backup", "/start"):
        say(bot, text, chat=99)
    say(bot, "halo")
    assert tg.calls == []


def test_backup_is_encrypted_and_restorable(client, db, bot, tg, secret, tmp_path, capsys):
    register(client, "vm-rahasia")
    say(bot, "/backup")
    body = next(c for m, c in tg.calls if m == "sendDocument")
    assert b"SQLite format" not in body and b"vm-rahasia" not in body

    name, data = backup.create_backup()
    src, dst = tmp_path / name, tmp_path / "pulih.db"
    src.write_bytes(data)
    assert backup.main([str(src), str(dst)]) == 0 and dst.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(dst) as c:
        assert c.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert c.execute("SELECT name FROM nodes").fetchall() == [("vm-rahasia",)]
    assert backup.main([str(src), str(dst)]) == 1  # tidak menimpa file yang sudah ada


def test_backup_needs_same_key(client, monkeypatch, bot, tg):
    say(bot, "/backup")
    assert tg.count("sendDocument") == 0 and "CP_SECRET_KEY belum diisi" in tg.texts()[0]
    monkeypatch.setattr(get_settings(), "secret_key", "a")
    _, data = backup.create_backup()
    monkeypatch.setattr(get_settings(), "secret_key", "b")
    with pytest.raises(backup.BackupError, match="berbeda"):
        backup.open_backup(data)


def test_weekly_schedule(client, db, bot, tg, secret):
    bot.backup_if_due()
    assert tg.count("sendDocument") == 2  # dua chat
    bot.backup_if_due()
    assert tg.count("sendDocument") == 2
    app_settings.put(db, _LAST_BACKUP, (utcnow() - timedelta(days=8)).isoformat())
    db.commit()
    tg.fail = {"sendDocument"}
    bot.backup_if_due()
    assert tg.texts()[0] == "Cadangan terjadwal gagal: sendDocument: ditolak"
    n = len(tg.calls)
    bot.backup_if_due()  # tidak langsung diulang
    assert len(tg.calls) == n


def test_one_unreachable_chat_does_not_cause_resend(client, bot, secret):
    sent = []

    def api(req):
        ok = b"\r\n43\r\n" not in req.content  # chat 43 belum menekan Start
        sent.append(ok)
        return httpx.Response(200, json={"ok": ok, "description": "chat not found", "result": True})

    bot.http = httpx.Client(transport=httpx.MockTransport(api))
    bot.backup_if_due()
    bot.backup_if_due()
    assert sent == [True, False]


def test_schedule_can_be_turned_off(client, bot, tg, secret):
    bot.every = None
    bot.backup_if_due()
    assert tg.calls == []


def test_failed_command_is_not_repeated(client, bot, tg):
    tg.updates, tg.fail = [{"update_id": 7, "message": {"chat": {"id": 42}, "text": "/status"}}], {"sendMessage"}
    bot.poll(0)
    tg.updates = []
    bot.poll(0)
    assert json.loads(tg.calls[-1][1])["offset"] == 8


def test_token_never_logged(client, bot, caplog, monkeypatch):
    def down(req):
        raise httpx.ConnectError(f"gagal ke {req.url}", request=req)

    bot.http = httpx.Client(transport=httpx.MockTransport(down))
    monkeypatch.setattr(bot._halt, "wait", lambda _: bot._halt.set())
    with caplog.at_level(logging.INFO):
        bot.run()
    assert "ConnectError" in caplog.text and "RAHASIA" not in caplog.text
