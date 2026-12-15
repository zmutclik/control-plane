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
from .traefik_version import SEVERITY, baseline, explain, node_versions, release_info, running_version, traefik_container

log = logging.getLogger(__name__)
_LAST_BACKUP = "telegram_last_backup"
_RETRY = 3600  # detik, jeda setelah cadangan terjadwal gagal
_ALERTS = "telegram_alerts"  # masalah yang sudah dikabarkan, disimpan supaya tidak terkirim ulang saat server restart
_ALERT_AFTER = 120  # detik masalah atau pulihnya harus bertahan dulu, supaya restart singkat tidak memicu pesan
COMMANDS = {
    "status": "Ringkasan server, node, DNS, dan sertifikat",
    "node": "Daftar node dan route yang bermasalah",
    "backup": "Kirim cadangan database sekarang",
    "traefik": "Rilis Traefik yang lebih baru dan kenapa perlu update",
}
_NOTES_MAX = 2800  # karakter catatan rilis per peringatan, supaya satu pesan tetap di bawah batas Telegram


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
    """Mis. "Traefik: v3.7.22 (vm-a); v3.6.25 (vm-b, vm-c); rilis baru: v3.8.2"."""
    rel, groups = release_info(db), {}
    for n in nodes:
        if c := traefik_container(n):
            groups.setdefault(running_version(c) or "?" if c.state == "running" else "tidak jalan", []).append(n.name)
    out = "Traefik: " + ("; ".join(f"{v} ({', '.join(ns)})" for v, ns in sorted(groups.items(), reverse=True))
                         or "tidak terlihat")
    if newer := [v for v in (rel["patch"], rel["latest"]) if v]:
        out += f"; rilis baru: {', '.join(newer)}"
    return out


def _link(url: str, text: str) -> str:
    return f'<a href="{escape(url)}">{escape(text)}</a>' if url else escape(text)


def _bullets(items: list[str], limit: int) -> list[str]:
    out = [f"• {escape(i[:200])}" for i in items[:limit]]
    return out + ([f"• … dan {len(items) - limit} lainnya"] if len(items) > limit else [])


def _advisories_html(advs: list[dict], head: str, limit: int) -> list[str]:
    if not advs:
        return []
    count: dict[str, int] = {}
    for a in advs:
        label = SEVERITY.get(a.get("severity", ""), "")
        count[label] = count.get(label, 0) + 1
    levels = ", ".join(f"{n} {k}" for k, n in count.items() if k) + \
        (f", {count['']} belum dicek" if count.get("") and len(count) > 1 else "")
    out = [f"🔒 <b>{len(advs)} celah keamanan {head}</b>" + (f" ({levels})" if levels else "") + ":"]
    shown = [a for a in advs if not a["unused"]][:limit] or advs[:limit]
    for a in shown:
        sev = SEVERITY.get(a.get("severity", ""), "")
        out.append(f"• {_link(a['url'], sev or a['id'])}: {escape(a.get('summary') or a['id'])}")
    if rest := len(advs) - len(shown):
        unused = sum(a["unused"] for a in advs if a not in shown)
        out.append(f"• … dan {rest} lainnya" + (f" ({unused} untuk fitur yang tidak dipakai node: Kubernetes, "
                                                 "plugin, provider lain)" if unused else ""))
    return out


def _fit(build: Callable[[int], list[str]]) -> str:
    """Kurangi butir per daftar sampai teksnya muat di _NOTES_MAX."""
    for limit in (8, 5, 3, 1, 0):
        text = "\n".join(build(limit))
        if len(text) <= _NOTES_MAX:
            return text
    return text[:_NOTES_MAX].rsplit("\n", 1)[0]  # tanpa tag yang terpotong: tiap baris HTML-nya lengkap


def patch_notes(p: dict) -> str:
    """Isi rilis patch: celah keamanan yang ditutup, lalu perbaikan tiap rilis."""
    def build(limit: int) -> list[str]:
        out = ["<b>Kenapa update:</b>"] + _advisories_html(p["advisories"], "diperbaiki", max(limit, 3))
        for v, n in p["releases"]:
            items = n["added"] + n["fixed"]
            out.append(f"<b>{_link(n['url'], v)}</b>" + ("" if items else ": tidak ada perubahan untuk node ini"))
            out += _bullets(items, limit)
            if n["hidden"]:
                out.append(f"  ({n['hidden']} butir untuk Kubernetes/provider lain tidak ditampilkan)")
        if migration := next((n["migration"] for _, n in reversed(p["releases"]) if n["migration"]), ""):
            out.append(_link(migration, "Panduan migrasi"))
        return out
    return _fit(build) if p["releases"] else "Catatan rilisnya belum terambil; dicoba lagi pada cek berikutnya."


def minor_notes(m: dict) -> str:
    """Pindah minor/major: dukungan minor baseline, celah yang belum ditutup di sana, dan fitur baru."""
    def build(limit: int) -> list[str]:
        out = ["<b>Kenapa update:</b>"]
        if m["since"] and m["releases_since"] >= 3:
            out.append(f"{m['minor']} tidak dapat rilis lagi sejak {m['last']} ({m['since']}), sedangkan versi yang "
                       f"lebih baru sudah {m['releases_since']} kali rilis. Kemungkinan {m['minor']} sudah tidak "
                       "didukung, jadi perbaikan keamanan berikutnya tidak akan datang ke sana.")
        head = f"diperbaiki di versi lebih baru, tidak di {m['minor']}"
        out += _advisories_html(m["advisories"], head, max(limit, 3))
        for x in m["minors"]:
            out.append(f"<b>Fitur baru {_link(x['url'], x['minor'])}</b>"
                       + ("" if x["added"] else ": lihat catatan rilis"))
            out += _bullets(x["added"], limit)
            if x["migration"]:
                out.append(f"  Sebelum pindah, baca {_link(x['migration'], 'panduan migrasi ' + x['minor'])}.")
        return out
    return _fit(build)


def traefik_notes_text(db: Session) -> str:
    """Jawaban /traefik."""
    info, ex = release_info(db), explain(db)
    running = node_versions(db)
    head = "Traefik di node: " + ("; ".join(f"{v} ({', '.join(ns)})" for v, ns in sorted(running.items(), reverse=True))
                                  or "belum ada")
    if info["checked"] is None:
        return f"{head}. Rilis di GitHub belum pernah dicek (CP_TRAEFIK_RELEASE_CHECK)."
    out = [escape(head) + f". Cek rilis {_ago(info['checked'])}, dibandingkan dengan versi tertua {ex['base']}."]
    if ex["patch"]:
        out.append(f"\n⚠️ <b>Patch {ex['patch']['version']}</b>\n" + patch_notes(ex["patch"]))
    if ex["latest"]:
        out.append(f"\nℹ️ <b>Versi baru {ex['latest']['version']}</b>\n" + minor_notes(ex["latest"]))
    if not (ex["patch"] or ex["latest"]):
        out.append("Sudah versi terbaru.")
    return "\n".join(out)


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
    ex = explain(db)
    for c in out:
        if c["key"].startswith("traefik-patch:") and ex["patch"]:
            c["notes"] = patch_notes(ex["patch"])
    if latest := release_info(db)["latest"]:
        out.append({
            "level": "warn", "area": "Traefik", "title": f"Traefik {latest} sudah rilis.", "when": None, "ok": "",
            "text": f"Versi tertua di node {ex['base']}. Baca catatan migrasinya sebelum pindah versi minor atau "
                    "major, lalu coba di satu node dulu lewat tab Pengaturan di halaman node.",
            "key": f"traefik-minor:{latest.rsplit('.', 1)[0]}", "subject": f"traefik-base:{ex['base']}",
            "notes": minor_notes(ex["latest"]) if ex["latest"] else ""})
    return out


def alive(db: Session) -> set[str]:
    """Subject yang masih ada. Butir yang subject-nya hilang (node dihapus atau dinonaktifkan, route dihapus, dst.)
    dilupakan tanpa kabar "sudah beres"."""
    from .web.routes import _online

    out = {f"traefik-base:{baseline(db)}"}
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
    notes = f"\n{c['notes']}" if c.get("notes") else ""  # HTML yang sudah di-escape
    return f"{'🔴' if c['level'] == 'bad' else '⚠️'} [{escape(c['area'])}] <b>{escape(c['title'])}</b> " \
           f"{escape(c['text'][:1500])}{when}{notes}"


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

    def send_long(self, chat: str, text: str) -> None:
        """Kirim HTML panjang dalam beberapa pesan, dipotong di antara baris."""
        msg = ""
        for line in text.split("\n"):
            if msg and len(msg) + len(line) > 3900:
                self.send(chat, msg, html=True)
                msg = ""
            msg += ("\n" if msg else "") + line
        if msg:
            self.send(chat, msg, html=True)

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
        elif command == "traefik":
            with self.session_factory() as db:
                text = traefik_notes_text(db)
            self.send_long(chat, text)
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
