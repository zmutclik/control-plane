"""Bot Telegram: cek kondisi, peringatan otomatis, dan cadangan database. Hanya melayani chat di CP_TELEGRAM_CHAT_ID.

Bot mengambil pesan sendiri (long-poll), jadi server tidak perlu bisa diakses dari internet.
"""
from __future__ import annotations

import json
import logging
from html import escape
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
from .models import AcmeOrder, Certificate, Node, utcnow
from .traefik_version import node_problem, release_info, running_version, target, traefik_container

log = logging.getLogger(__name__)
_LAST_BACKUP = "telegram_last_backup"
_RETRY = 3600  # detik, jeda setelah cadangan terjadwal gagal
_ALERTS = "telegram_alerts"  # masalah yang sudah dikabarkan, disimpan supaya tidak terkirim ulang saat server restart
_ALERT_AFTER = 120  # detik masalah atau pulihnya harus bertahan dulu, supaya restart singkat tidak memicu pesan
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


def conditions(db: Session) -> list[dict]:
    """Semua yang dikabarkan: isi Dashboard (web.routes.attention), ditambah rilis Traefik minor/major baru,
    yang tidak ditaruh di Dashboard supaya tidak mengganjal terus di sana."""
    from .web.routes import _backup_state, attention

    nodes = list(db.scalars(select(Node).order_by(Node.name)))
    out = attention(db, nodes, _backup_state(db))
    if latest := release_info(db)["latest"]:
        out.append({
            "level": "warn", "area": "Traefik", "title": f"Traefik {latest} sudah rilis.", "when": None, "ok": "",
            "text": f"Target sekarang {target()}. Baca catatan migrasinya sebelum pindah versi minor atau major, "
                    "lalu coba di satu node dulu.",
            "key": f"traefik-minor:{latest.rsplit('.', 1)[0]}", "subject": f"traefik-target:{target()}"})
    return out


def alive(db: Session) -> set[str]:
    """Subject yang masih ada. Butir yang subject-nya hilang (node dihapus atau dinonaktifkan, route dihapus, dst.)
    dilupakan tanpa kabar "sudah beres"."""
    from .web.routes import _online

    out = {f"traefik-target:{target()}"}
    for n in db.scalars(select(Node).where(Node.status == "approved")):
        out.add(f"node:{n.id}")
        if _online(n):
            out.add(f"node-online:{n.id}")
        out.update(f"route:{r.id}" for r in n.routes if r.enabled)
    out.update(f"certificate:{i}" for i in db.scalars(select(Certificate.id)))
    out.update(f"order:{i}" for i in db.scalars(select(AcmeOrder.id)))
    return out


def alert_line(c: dict) -> str:
    when = f" {_ago(c['when'])}" if c.get("when") is not None else ""
    return f"{'🔴' if c['level'] == 'bad' else '⚠️'} [{escape(c['area'])}] <b>{escape(c['title'])}</b> " \
           f"{escape(c['text'][:1500])}{when}"


def ok_line(c: dict) -> str:
    if c["title"].endswith((".", ":")) or not c["ok"]:
        return f"✅ [{escape(c['area'])}] Sudah beres: <b>{escape(c['title'].rstrip(':'))}</b>"
    return f"✅ [{escape(c['area'])}] <b>{escape(c['title'])}</b> {escape(c['ok'])}."


def _known(raw: str) -> dict[str, dict]:
    """Masalah yang sudah dikabarkan: kunci -> level, kabar saat beres, subject.

    Format lama (kunci -> nama) dari versi sebelumnya ditandai legacy: masih dianggap sudah dikabarkan,
    tetapi bila hilang dilupakan tanpa kabar, karena kuncinya belum tentu sama dengan yang sekarang.
    """
    return {k: v if isinstance(v, dict) else {"level": "bad", "ok": "", "subject": "", "legacy": True}
            for k, v in json.loads(raw).items()}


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
        self._ok_since: dict[str, float] = {}
        self._backup_failed = False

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

    def send(self, chat: str, text: str, html: bool = False) -> None:
        body = {"chat_id": chat, "text": text[:4000]}
        if html:  # tidak dipotong: teks HTML yang terpotong ditolak Telegram, jadi pemanggil membaginya sendiri
            body = {"chat_id": chat, "text": text, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}
        self._call("sendMessage", json=body)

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
            # Dicoba lagi tiap jam, tetapi dikabarkan sekali saja. Bila tetap gagal, Dashboard dan bot mengabarkan
            # "Cadangan otomatis terlambat" sehari setelah jadwal
            if not self._backup_failed:
                self._backup_failed = self._broadcast([f"🔴 [Cadangan] Cadangan terjadwal gagal: {escape(str(e))}"])
        else:
            self._retry_at, self._backup_failed = 0.0, False

    # ---------- peringatan ----------
    def send_alerts(self) -> None:
        """Kabarkan masalah baru dan yang sudah beres, masing-masing sekali.

        Supaya tidak menjadi spam: masalah atau pulihnya harus bertahan _ALERT_AFTER detik dulu, semua kabar dalam
        satu putaran digabung dalam satu pesan, dan peringatan yang naik menjadi masalah dikabarkan sekali lagi.
        """
        with self.session_factory() as db:
            known = _known(app_settings.get(db, _ALERTS, "{}"))
            now = {c["key"]: c for c in conditions(db)}
            live = alive(db)
        t, new, lines = time.monotonic(), {}, []
        for key, c in now.items():
            old = known.get(key)
            entry = {"level": c["level"], "ok": ok_line(c), "subject": c["subject"]}
            if old is not None and (c["level"] != "bad" or old["level"] == "bad"):
                new[key] = entry | {"level": old["level"]}  # sudah dikabarkan
            elif t - self._bad_since.setdefault(key, t) >= _ALERT_AFTER:
                new[key] = entry
                lines.append(alert_line(c))
            elif old is not None:
                new[key] = old
        for key, old in known.items():
            if key in now or old.get("legacy") or (old["subject"] and old["subject"] not in live):
                continue  # masih ada, atau subject-nya dihapus: dilupakan tanpa kabar
            if key.startswith("dns:") and dns_sync.last_result is None:
                new[key] = old  # sync DNS pertama setelah restart belum selesai
            elif t - self._ok_since.setdefault(key, t) >= _ALERT_AFTER:
                lines.append(old["ok"])
            else:
                new[key] = old
        if lines and not self._broadcast(lines):
            return  # belum dicatat, jadi dicoba lagi pada putaran berikutnya
        # Hitungan waktu hanya untuk yang belum dikabarkan, dan diulang dari awal bila keadaannya berbalik
        self._bad_since = {k: v for k, v in self._bad_since.items()
                           if k in now and (k not in new or new[k]["level"] != now[k]["level"])}
        self._ok_since = {k: v for k, v in self._ok_since.items() if k not in now and k in new}
        if new != known:
            with self.session_factory() as db:
                app_settings.put(db, _ALERTS, json.dumps(new))
                db.commit()

    def _broadcast(self, lines: list[str]) -> bool:
        """Kirim baris-baris HTML, digabung dalam pesan sebatas panjang maksimal Telegram.

        True bila minimal satu chat menerima semuanya, supaya chat yang rusak tidak membuat pesan terkirim ulang terus.
        """
        messages = [""]
        for line in lines:
            if messages[-1] and len(messages[-1]) + len(line) > 3900:
                messages.append("")
            messages[-1] += ("\n\n" if messages[-1] else "") + line
        sent = False
        for chat in self.chats:
            try:
                for text in messages:
                    self.send(chat, text, html=True)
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
