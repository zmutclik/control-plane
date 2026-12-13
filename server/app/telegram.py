"""Bot Telegram: cek kondisi dan kirim cadangan database. Hanya melayani chat di CP_TELEGRAM_CHAT_ID.

Bot mengambil pesan sendiri (long-poll), jadi server tidak perlu bisa diakses dari internet.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import __version__, app_settings
from .backup import BackupError, create_backup
from .config import Settings
from .dns import sync as dns_sync
from .inventory import audit
from .models import Node, utcnow

log = logging.getLogger(__name__)
_LAST_BACKUP = "telegram_last_backup"
_RETRY = 3600  # detik, jeda setelah cadangan terjadwal gagal
COMMANDS = {
    "status": "Ringkasan server, node, DNS, dan sertifikat",
    "node": "Daftar node dan route yang bermasalah",
    "backup": "Kirim cadangan database sekarang",
}


class TelegramError(RuntimeError):
    """Pesannya tidak pernah memuat URL, karena URL API Telegram berisi token bot."""


def _last_backup(db: Session) -> datetime | None:
    value = app_settings.get(db, _LAST_BACKUP)
    return datetime.fromisoformat(value) if value else None


def _ago(t: datetime | None) -> str:
    if t is None:
        return "belum pernah"
    s = int((utcnow() - t).total_seconds())
    return f"{s} detik lalu" if s < 60 else f"{s // 60} menit lalu" if s < 3600 else \
        f"{s // 3600} jam lalu" if s < 86400 else f"{s // 86400} hari lalu"


def _problems(node: Node) -> list[str]:
    from .web.routes import route_state

    return [f"{r.name}: {st['label']}" for r in node.routes if (st := route_state(r))["level"] == "bad"]


def status_text(db: Session) -> str:
    from .web.routes import _expiring, _online, days_left

    nodes = list(db.scalars(select(Node).order_by(Node.name)))
    active = [n for n in nodes if n.status == "approved"]
    offline = [n.name for n in active if not _online(n)]
    waiting = [n.name for n in nodes if n.status == "pending" or n.claim]
    bad = sum(len(_problems(n)) for n in active)
    last, certs = dns_sync.last_result, _expiring(db)
    out = [f"Server: jalan (versi {__version__})",
           f"Node: {len(active) - len(offline)} dari {len(active)} online" + (f", offline: {', '.join(offline)}" if offline else "")]
    if waiting:
        out.append(f"Menunggu persetujuan: {', '.join(waiting)}")
    out.append(f"Route bermasalah: {bad}" + (" (lihat /node)" if bad else ""))
    out.append("Sync DNS: " + ("belum jalan" if last is None else f"{len(last.errors)} error" if last.errors else "baik"))
    out.append("Sertifikat: " + ("; ".join(f"{c.name} sisa {days_left(c)} hari" for c in certs) or "baik"))
    out.append(f"Cadangan terakhir: {_ago(_last_backup(db))}")
    return "\n".join(out)


def node_text(db: Session) -> str:
    from .web.routes import _online

    out = []
    for n in db.scalars(select(Node).order_by(Node.name)):
        state = {"pending": "menunggu persetujuan", "disabled": "dinonaktifkan"}.get(n.status) or \
            ("online" if _online(n) else "OFFLINE")
        running = sum(c.state == "running" for c in n.containers)
        out.append(f"{n.name}: {state}\n  {n.effective_internal_ip or 'IP tidak diketahui'}, lapor {_ago(n.last_seen)}\n"
                   f"  container {running} dari {len(n.containers)} jalan, route {len(n.routes)}"
                   + "".join(f"\n  - {p}" for p in (_problems(n) if n.status == "approved" else [])))
    return "\n\n".join(out) or "Belum ada node."


class TelegramBot(threading.Thread):
    def __init__(self, session_factory: Callable[[], Session], s: Settings, client: httpx.Client | None = None):
        super().__init__(daemon=True, name="telegram")
        self.session_factory = session_factory
        self.chats = [c.strip() for c in s.telegram_chat_id.split(",") if c.strip()]
        self.every = timedelta(days=s.backup_interval_days) if s.backup_interval_days > 0 else None
        self.http = client or httpx.Client(timeout=40)
        self._url = f"https://api.telegram.org/bot{s.telegram_bot_token}/"
        self._halt = threading.Event()
        self._offset = 0
        self._retry_at = 0.0

    # ---------- API Telegram ----------
    def _call(self, method: str, **kw):
        try:
            r = self.http.post(self._url + method, **kw)
            data = r.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as e:
            raise TelegramError(f"{method}: {type(e).__name__}") from None
        if not data.get("ok"):
            raise TelegramError(f"{method}: {data.get('description') or r.status_code}")
        return data["result"]

    def send(self, chat: str, text: str) -> None:
        self._call("sendMessage", json={"chat_id": chat, "text": text[:4000]})

    # ---------- cadangan ----------
    def send_backup(self, chats: list[str], actor: str) -> None:
        name, data = create_backup()
        failed = []
        for chat in chats:
            try:
                self._call("sendDocument", data={"chat_id": chat, "caption": "Terenkripsi dengan CP_SECRET_KEY server."},
                           files={"document": (name, data, "application/octet-stream")}, timeout=120)
            except TelegramError as e:
                log.warning("cadangan tidak terkirim ke chat %s: %s", chat, e)
                failed.append(e)
        if len(failed) == len(chats):  # satu chat menerima sudah cukup, supaya tidak dikirim ulang terus
            raise failed[0]
        with self.session_factory() as db:
            app_settings.put(db, _LAST_BACKUP, utcnow().isoformat(timespec="seconds"))
            audit(db, actor, "backup.send", f"{name} ({len(data) // 1024} KB) ke Telegram")
            db.commit()

    def backup_if_due(self) -> None:
        if self.every is None or time.monotonic() < self._retry_at:
            return
        with self.session_factory() as db:
            last = _last_backup(db)
        if last is not None and utcnow() - last < self.every:
            return
        self._retry_at = time.monotonic() + _RETRY
        try:
            self.send_backup(self.chats, "telegram:jadwal")
        except (BackupError, TelegramError) as e:
            log.error("cadangan terjadwal gagal: %s", e)
            for chat in self.chats:
                self.send(chat, f"Cadangan terjadwal gagal: {e}")
        else:
            self._retry_at = 0.0

    # ---------- perintah ----------
    def handle(self, update: dict) -> None:
        msg = update.get("message") or {}
        chat, text = str((msg.get("chat") or {}).get("id", "")), msg.get("text") or ""
        if not chat or not text.startswith("/"):
            return
        if chat not in self.chats:
            log.warning("perintah Telegram dari chat %s diabaikan (tidak ada di CP_TELEGRAM_CHAT_ID)", chat)
            return
        command = text.split()[0][1:].split("@")[0].lower()
        if command == "backup":
            try:
                self.send_backup([chat], f"telegram:{chat}")
            except (BackupError, TelegramError) as e:
                self.send(chat, f"Cadangan gagal: {e}")
        elif command in ("status", "node"):
            with self.session_factory() as db:
                reply = status_text(db) if command == "status" else node_text(db)
            self.send(chat, reply)
        else:
            self.send(chat, "\n".join(f"/{k} - {v}" for k, v in COMMANDS.items()))

    def poll(self, timeout: int = 25) -> None:
        for u in self._call("getUpdates", json={"offset": self._offset, "timeout": timeout, "allowed_updates": ["message"]}):
            self._offset = u["update_id"] + 1  # dicatat dulu, supaya pesan yang gagal tidak diulang terus
            try:
                self.handle(u)
            except Exception as e:
                log.error("perintah Telegram gagal: %s", e if isinstance(e, TelegramError) else type(e).__name__)

    def run(self) -> None:
        menu = False
        while not self._halt.is_set():
            try:
                if not menu:
                    self._call("setMyCommands", json={"commands": [
                        {"command": k, "description": v} for k, v in COMMANDS.items()]})
                    menu = True
                self.backup_if_due()
                self.poll()
            except Exception as e:
                log.warning("bot Telegram: %s", e if isinstance(e, TelegramError) else type(e).__name__)
                self._halt.wait(15)

    def stop(self) -> None:
        self._halt.set()
