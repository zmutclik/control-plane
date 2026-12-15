"""Bot Telegram: cek kondisi, peringatan otomatis, dan cadangan database. Hanya melayani chat di CP_TELEGRAM_CHAT_ID.

Bot mengambil pesan sendiri (long-poll), jadi server tidak perlu bisa diakses dari internet.
"""
from __future__ import annotations

import json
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
from .models import AcmeOrder, Node, utcnow
from .traefik_version import node_problem, release_info, running_version, target, traefik_container

log = logging.getLogger(__name__)
_LAST_BACKUP = "telegram_last_backup"
_RETRY = 3600  # detik, jeda setelah cadangan terjadwal gagal
_ALERTS = "telegram_alerts"  # masalah yang sudah dikabarkan, disimpan supaya tidak terkirim ulang saat server restart
_ALERT_AFTER = 120  # detik masalah harus bertahan sebelum dikabarkan, supaya restart singkat tidak memicu pesan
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
    out.append(traefik_text(db, [n for n in active if _online(n)]))
    out.append(f"Cadangan terakhir: {_ago(_last_backup(db))}")
    return "\n".join(out)


def traefik_text(db: Session, nodes: list[Node]) -> str:
    rel = release_info(db)
    off = [f"{n.name} ({running_version(c) if c.state == 'running' else 'tidak jalan'})"
           for n in nodes if node_problem(n)[0] and (c := traefik_container(n))]
    out = f"Traefik: target {target() or 'tidak diketahui'}, " + (f"berbeda: {', '.join(off)}" if off else "semua node sesuai")
    if newer := [v for v in (rel["patch"], rel["latest"]) if v]:
        out += f"; rilis baru: {', '.join(newer)}"
    return out


def node_text(db: Session) -> str:
    from .web.routes import _online

    out = []
    for n in db.scalars(select(Node).order_by(Node.name)):
        state = {"pending": "menunggu persetujuan", "disabled": "dinonaktifkan"}.get(n.status) or \
            ("online" if _online(n) else "OFFLINE")
        running = sum(c.state == "running" for c in n.containers)
        tr = traefik_container(n)
        traefik = f", Traefik {running_version(tr) or '?'}" if tr else ""
        out.append(f"{n.name}: {state}\n  {n.effective_internal_ip or 'IP tidak diketahui'}, lapor {_ago(n.last_seen)}\n"
                   f"  container {running} dari {len(n.containers)} jalan, route {len(n.routes)}{traefik}"
                   + "".join(f"\n  - {p}" for p in (_problems(n) if n.status == "approved" else [])))
    return "\n\n".join(out) or "Belum ada node."


def conditions(db: Session) -> dict[str, tuple[str, str]]:
    """Semua yang dipantau: kunci -> (nama, masalah). Masalah kosong = baik."""
    from .web.routes import _online

    out = {}
    for n in db.scalars(select(Node).where(Node.status == "approved").order_by(Node.name)):
        out[f"node:{n.id}"] = (f"Node {n.name}", "" if _online(n) else f"offline, lapor terakhir {_ago(n.last_seen)}")
        if _online(n):  # laporan node offline sudah usang
            out[f"traefik:{n.id}"] = (f"Traefik di node {n.name}", node_problem(n)[1])
    # Kuncinya memuat versi, jadi setiap rilis baru dikabarkan sekali. Setelah target dinaikkan, kuncinya hilang tanpa pesan
    rel, want = release_info(db), target()
    if rel["patch"]:
        out[f"traefik-patch:{rel['patch']}"] = (
            f"Traefik {rel['patch']}", f"sudah rilis, target sekarang {want}. Biasanya berisi perbaikan keamanan. Naikkan tag "
            "image di deploy/node/docker-compose.yml, lalu jalankan ulang installer di satu node dulu.")
    if rel["latest"]:
        out[f"traefik-minor:{rel['latest'].rsplit('.', 1)[0]}"] = (
            f"Traefik {rel['latest']}", f"sudah rilis, target sekarang {want}. Baca catatan migrasinya sebelum pindah versi "
            "minor atau major, lalu coba di satu node dulu.")
    # Yang dilihat jumlah gagalnya, karena status berganti ke "running" setiap kali dicoba lagi
    for o in db.scalars(select(AcmeOrder).order_by(AcmeOrder.id)):
        out[f"cert:{o.id}"] = (f"Sertifikat {', '.join(o.domains)}", f"gagal diminta: {o.last_error[:500]}" if o.failures else "")
    if (last := dns_sync.last_result) is not None:
        for provider, label in (("cloudflare", "Cloudflare"), ("pihole", "Pi-hole")):
            errors = [e for e in last.errors if e.startswith(f"[{provider}]")]
            more = f"\n(dan {len(errors) - 3} lainnya)" if len(errors) > 3 else ""
            out[f"dns:{provider}"] = (f"Sync DNS {label}", "gagal:\n" + "\n".join(e[:300] for e in errors[:3]) + more if errors else "")
    return out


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
        self._bad_since: dict[str, float] = {}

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

    # ---------- peringatan ----------
    def send_alerts(self) -> None:
        """Kabarkan masalah baru dan yang sudah pulih, masing-masing sekali."""
        with self.session_factory() as db:
            known: dict[str, str] = json.loads(app_settings.get(db, _ALERTS, "{}"))
            now = conditions(db)
        # Node atau sertifikat yang dihapus bukan "pulih", jadi dilupakan tanpa pesan.
        # DNS tidak ada di daftar hanya selama sync pertama setelah restart belum selesai.
        new = {k: v for k, v in known.items() if k in now or k.startswith("dns:")}
        self._bad_since = {k: t for k, t in self._bad_since.items() if now.get(k, ("", ""))[1]}
        lines = []
        for key, (label, problem) in now.items():
            if problem and key not in known:
                if time.monotonic() - self._bad_since.setdefault(key, time.monotonic()) >= _ALERT_AFTER:
                    new[key] = label
                    lines.append(f"⚠️ {label} {problem}")
            elif not problem and key in known:
                del new[key]
                lines.append(f"✅ {label} sudah normal lagi")
        if lines and not self._broadcast("\n\n".join(lines)):
            return  # belum dicatat, jadi dicoba lagi pada putaran berikutnya
        if new != known:
            with self.session_factory() as db:
                app_settings.put(db, _ALERTS, json.dumps(new))
                db.commit()

    def _broadcast(self, text: str) -> bool:
        """True bila minimal satu chat menerima, supaya chat yang rusak tidak membuat pesan terkirim ulang terus."""
        sent = False
        for chat in self.chats:
            try:
                self.send(chat, text)
                sent = True
            except TelegramError as e:
                log.warning("peringatan tidak terkirim ke chat %s: %s", chat, e)
        return sent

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
                self.send_alerts()
                self.backup_if_due()
                self.poll()
            except Exception as e:
                log.warning("bot Telegram: %s", e if isinstance(e, TelegramError) else type(e).__name__)
                self._halt.wait(15)

    def stop(self) -> None:
        self._halt.set()
