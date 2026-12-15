"""Bot Telegram dan cadangan database, dengan API Telegram tiruan."""
import json
import logging
import sqlite3
from datetime import timedelta

import httpx
import pytest
from conftest import container, register, report

from app import app_settings, backup, telegram
from app.config import Settings, get_settings
from app.db import SessionLocal
from app.dns import sync as dns_sync
from app.models import AcmeOrder, Node, utcnow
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
    monkeypatch.setattr(get_settings(), "secret_key", "")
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
    assert tg.texts()[0] == "🔴 [Cadangan] Cadangan terjadwal gagal: sendDocument: ditolak"
    n = len(tg.calls)
    bot.backup_if_due()  # tidak langsung diulang
    assert len(tg.calls) == n
    bot._retry_at = 0
    bot.backup_if_due()  # dicoba lagi, tetapi gagalnya tidak dikabarkan lagi
    assert tg.count("sendDocument") == 6 and len(tg.texts()) == 2
    tg.fail = set()
    bot._retry_at = 0
    bot.backup_if_due()
    assert not bot._backup_failed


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


@pytest.fixture
def clock(monkeypatch):
    """Jam bot yang bisa dimajukan. Hasil sync DNS dikosongkan, seperti server yang baru jalan."""
    now = [1000.0]
    monkeypatch.setattr(telegram.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(dns_sync, "last_result", None)
    return now


def wait_alerts(bot, clock):
    bot.send_alerts()
    clock[0] += 121
    bot.send_alerts()


def set_seen(db, hours, node_id=1):
    db.get(Node, node_id).last_seen = utcnow() - timedelta(hours=hours)
    db.commit()


def test_alert_node_offline_once_and_recovery(client, db, bot, tg, clock):
    report(client, register(client, "vm-a"), [])
    wait_alerts(bot, clock)
    set_seen(db, 2)
    bot.send_alerts()
    clock[0] += 60
    bot.send_alerts()
    assert tg.texts() == []  # belum cukup lama
    clock[0] += 61
    bot.send_alerts()
    assert tg.texts() == ["🔴 [Node] <b>vm-a</b> Agent tidak melapor, terakhir 2 jam lalu"] * 2  # dua chat

    restarted = TelegramBot(SessionLocal, Settings(telegram_bot_token=TOKEN, telegram_chat_id="42"), bot.http)
    wait_alerts(restarted, clock)
    assert len(tg.texts()) == 2  # tidak terulang setelah restart
    set_seen(db, 0)
    restarted.send_alerts()
    assert len(tg.texts()) == 2  # pulihnya juga harus bertahan dulu
    clock[0] += 121
    restarted.send_alerts()
    restarted.send_alerts()
    assert tg.texts()[2:] == ["✅ [Node] <b>vm-a</b> online lagi."]


def test_short_outage_is_silent(client, db, bot, tg, clock):
    report(client, register(client), [])
    for hours in (2, 0, 2):  # hitungan diulang dari awal setelah node kembali
        set_seen(db, hours)
        bot.send_alerts()
        clock[0] += 90
    assert tg.texts() == []


def test_disabled_node_is_forgotten_silently(client, db, bot, tg, clock):
    report(client, register(client), [])
    set_seen(db, 2)
    wait_alerts(bot, clock)
    db.get(Node, 1).status = "disabled"
    db.commit()
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2


def test_alert_dns_per_provider(client, bot, tg, clock, monkeypatch):
    bad = dns_sync.SyncResult(dry_run=False)
    bad.errors = ["[pihole] a.rs.local: timeout"]
    monkeypatch.setattr(dns_sync, "last_result", bad)
    wait_alerts(bot, clock)
    assert tg.texts()[0] == "🔴 [DNS] <b>Sync DNS Pi-hole gagal:</b> [pihole] a.rs.local: timeout"
    monkeypatch.setattr(dns_sync, "last_result", None)  # server restart, sync pertama belum jalan
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2
    monkeypatch.setattr(dns_sync, "last_result", dns_sync.SyncResult(dry_run=False))
    wait_alerts(bot, clock)
    assert tg.texts()[2] == "✅ [DNS] Sudah beres: <b>Sync DNS Pi-hole gagal</b>"


def test_alert_certificate_stays_while_retrying(client, db, bot, tg, clock):
    order = AcmeOrder(domains=["*.rs.id"], status="error", failures=1, last_error="ditolak")
    db.add(order)
    db.commit()
    wait_alerts(bot, clock)
    assert tg.texts()[0] == "🔴 [Sertifikat] <b>*.rs.id</b> gagal diminta ke Let&#x27;s Encrypt: ditolak"
    order.status = "running"
    db.commit()
    bot.send_alerts()
    assert len(tg.texts()) == 2
    order.status, order.failures = "issued", 0
    db.commit()
    wait_alerts(bot, clock)
    assert tg.texts()[2] == "✅ [Sertifikat] <b>*.rs.id</b> sudah beres."


def test_unsent_alert_is_retried(client, db, bot, tg, clock):
    report(client, register(client), [])
    set_seen(db, 2)
    tg.fail = {"sendMessage"}
    wait_alerts(bot, clock)
    tg.fail, tg.calls = set(), []
    bot.send_alerts()
    bot.send_alerts()
    assert len(tg.texts()) == 2


def test_alert_pending_node(client, bot, tg, clock, monkeypatch):
    """Isi Dashboard ikut dikabarkan: di sini node yang menunggu persetujuan."""
    monkeypatch.setattr(get_settings(), "auto_approve", False)
    register(client, "vm-b")
    wait_alerts(bot, clock)
    assert tg.texts()[0].startswith("⚠️ [Node] <b>vm-b</b> (")
    assert tg.texts()[0].endswith("ingin bergabung.")


def test_flapping_is_silent_and_deleted_node_is_forgotten(client, db, bot, tg, clock):
    report(client, register(client, "vm-a"), [])
    set_seen(db, 2)
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2
    for hours in (0, 2, 0, 2):  # online sebentar-sebentar: tidak ada kabar "online lagi"
        set_seen(db, hours)
        bot.send_alerts()
        clock[0] += 90
    assert len(tg.texts()) == 2
    db.delete(db.get(Node, 1))
    db.commit()
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2

