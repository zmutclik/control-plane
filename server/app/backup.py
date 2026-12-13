"""Cadangan database SQLite: dikompres lalu dienkripsi dengan CP_SECRET_KEY.

Membuka cadangan (CP_SECRET_KEY harus sama dengan saat cadangan dibuat):
  python -m app.backup control-plane-2026-12-13-0700.db.gz.enc control-plane.db
"""
from __future__ import annotations

import gzip
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime

from cryptography.fernet import InvalidToken

from .certs import _fernet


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
