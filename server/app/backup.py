"""Cadangan database SQLite: dikompres lalu dienkripsi dengan CP_SECRET_KEY.

Cadangan bisa dikembalikan lewat UI (menu Cadangan) atau dibuka manual.
Membuka cadangan (CP_SECRET_KEY harus sama dengan saat cadangan dibuat):
  python -m app.backup control-plane-2026-12-13-0700.db.gz.enc control-plane.db
"""
from __future__ import annotations

import gzip
import os
import sqlite3
import sys
import threading
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

from cryptography.fernet import InvalidToken
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.pool import StaticPool

from .certs import CertError, _fernet, decrypt_key

_KEEP_SAFETY = 5  # jumlah salinan "sebelum-impor" yang disimpan
_BUSY_SECONDS = 30  # batas menunggu penulis lain selesai
_restore_lock = threading.Lock()


class BackupError(RuntimeError):
    """Pesan ditampilkan ke admin."""


def _cipher():
    f = _fernet()
    if f is None:
        raise BackupError("CP_SECRET_KEY belum diisi. Tanpa itu, cadangan berisi token dan private key yang bisa dibaca siapa pun.")
    return f


def create_backup() -> tuple[str, bytes]:
    """Return (nama file, isi terenkripsi). Aman saat server sedang dipakai, dan tidak menulis file sementara."""
    from .db import engine

    cipher = _cipher()
    if engine.dialect.name != "sqlite":
        raise BackupError("Cadangan otomatis hanya mendukung SQLite. Untuk PostgreSQL pakai pg_dump.")
    with closing(engine.raw_connection()) as src, closing(sqlite3.connect(":memory:")) as copy:
        src.driver_connection.backup(copy)
        data = copy.serialize()
    return f"control-plane-{datetime.now():%Y-%m-%d-%H%M}.db.gz.enc", cipher.encrypt(gzip.compress(data))


def open_backup(data: bytes) -> bytes:
    try:
        return gzip.decompress(_cipher().decrypt(data))
    except InvalidToken:
        raise BackupError("CP_SECRET_KEY berbeda dari saat cadangan dibuat, atau filenya rusak.") from None


def restore_blocker() -> str:
    """Alasan server ini tidak bisa mengimpor cadangan. Kosong bila bisa."""
    from .db import engine

    if engine.dialect.name != "sqlite":
        return "Pemulihan hanya mendukung SQLite. Untuk PostgreSQL pakai pg_restore."
    if _fernet() is None:
        return "Isi CP_SECRET_KEY di .env dengan kunci yang dipakai saat cadangan dibuat, lalu jalankan ulang server."
    return ""


def _load(data: bytes) -> sqlite3.Connection:
    """Buka dan periksa cadangan di memori, sekaligus naikkan skemanya bila dari versi lama."""
    from .db import Base, init_db
    from .models import AppSetting, Certificate, Node

    raw = bytearray(open_backup(data))
    raw[18:20] = b"\x01\x01"  # penanda WAL di header; database WAL tidak bisa dibuka di memori
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    try:
        conn.deserialize(bytes(raw))
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("Isi cadangan rusak.")
        mem = create_engine("sqlite://", creator=lambda: conn, poolclass=StaticPool)
        tables = Base.metadata.tables
        have = {t: {c["name"] for c in inspect(mem).get_columns(t)} for t in inspect(mem).get_table_names()}
        if not {"nodes", "routes"} <= have.keys():
            raise BackupError("File ini bukan cadangan control-plane.")
        if any(t not in tables or cols - set(tables[t].columns.keys()) for t, cols in have.items()):
            raise BackupError("Cadangan dibuat oleh control-plane yang lebih baru. Perbarui server ini dulu.")
        init_db(mem)
        for name, table in tables.items():
            if set(table.columns.keys()) - {c["name"] for c in inspect(mem).get_columns(name)}:
                raise BackupError("Cadangan dibuat oleh versi yang terlalu lama untuk dipulihkan.")
        with mem.connect() as c:
            for column in (Certificate.key_pem, AppSetting.value, Node.tunnel_token):
                for stored in c.scalars(select(column).where(column != "")):
                    decrypt_key(stored)
        return conn
    except (sqlite3.Error, CertError) as e:
        conn.close()
        raise BackupError(f"Isi cadangan tidak bisa dibaca: {e}") from None
    except BaseException:
        conn.close()
        raise


def _data_folder() -> Path:
    from .db import engine

    return Path(engine.url.database).resolve().parent


def _save_safety_copy() -> Path:
    folder = _data_folder()
    path = folder / f"sebelum-impor-{datetime.now():%Y-%m-%d-%H%M%S-%f}.db.gz.enc"
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(create_backup()[1])
    for old in sorted(folder.glob("sebelum-impor-*.db.gz.enc"))[:-_KEEP_SAFETY]:
        old.unlink(missing_ok=True)
    return path


def restore_backup(data: bytes, actor: str) -> Path:
    """Ganti seluruh isi database dengan cadangan, tanpa menghentikan server. Return salinan data sebelumnya.

    Pemanggil tidak boleh sedang memegang transaksi database. Bila gagal, data lama tetap utuh.
    """
    from .app_settings import purge_cloudflare
    from .auth import ensure_session_key
    from .config import get_settings
    from .db import SessionLocal, engine
    from .inventory import audit, refresh_all_nodes
    from .models import AcmeOrder

    if reason := restore_blocker():
        raise BackupError(reason)
    with _restore_lock, closing(_load(data)) as src:
        with SessionLocal() as db:
            # Hasilnya disimpan berdasarkan nomor permintaan, yang bisa menunjuk domain lain setelah data diganti
            if db.scalar(select(AcmeOrder.id).where(AcmeOrder.status == "running").limit(1)):
                raise BackupError("Sertifikat sedang diminta ke Let's Encrypt. Coba lagi beberapa menit lagi.")
        try:
            safety = _save_safety_copy()
        except OSError as e:
            raise BackupError(f"Data sekarang tidak bisa disalin dulu, jadi pemulihan dibatalkan: {e.strerror}") from None
        deadline = time.monotonic() + _BUSY_SECONDS

        def give_up(status: int, *_) -> None:
            if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) and time.monotonic() > deadline:
                raise BackupError("Database sedang sibuk. Coba lagi sebentar lagi.")

        try:
            with closing(engine.raw_connection()) as dst:
                src.backup(dst.driver_connection, progress=give_up)  # satu transaksi: semua atau tidak sama sekali
        except sqlite3.Error as e:
            raise BackupError(f"Database tidak bisa diganti: {e}") from None
        with SessionLocal() as db:
            ensure_session_key(db)
            purge_cloudflare(db, get_settings())  # cadangan lama masih bisa berisi token
            audit(db, actor, "backup.restore", f"data sebelumnya disimpan di {safety}")
            refresh_all_nodes(db, actor)
            db.commit()
    return safety


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("pakai: python -m app.backup <cadangan.db.gz.enc> <hasil.db>", file=sys.stderr)
        return 2
    try:
        with open(argv[0], "rb") as f:
            data = open_backup(f.read())
        # "x": jangan sampai menimpa database yang sedang dipakai
        with open(argv[1], "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
            f.write(data)
    except (BackupError, OSError) as e:
        print(f"GAGAL: {e}", file=sys.stderr)
        return 1
    print(f"Cadangan dibuka ke {argv[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
