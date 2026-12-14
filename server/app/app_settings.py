"""Pengaturan yang diisi lewat UI dan disimpan di database. Nilai rahasia dienkripsi."""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from .certs import decrypt_key, encrypt_key
from .config import Settings
from .models import AppSetting

# Dulu token Cloudflare diisi lewat UI. Sekarang hanya dari CP_CLOUDFLARE_API_TOKEN, sisanya dihapus
_OLD_CLOUDFLARE = ("cloudflare_token", "cloudflare_zones", "cloudflare_dns_sync")
ACME_EMAIL = "acme_email"

log = logging.getLogger(__name__)


def get(db: Session, key: str, default: str = "") -> str:
    row = db.get(AppSetting, key)
    return decrypt_key(row.value) if row else default


def put(db: Session, key: str, value: str, secret: bool = False) -> None:
    row = db.get(AppSetting, key) or AppSetting(key=key)
    row.value = encrypt_key(value) if secret else value
    db.add(row)


def purge_cloudflare(db: Session, s: Settings) -> bool:
    """Hapus token Cloudflare lama dari database. Ditunda selama env kosong, supaya token satu-satunya tidak hilang."""
    rows = [row for key in _OLD_CLOUDFLARE if (row := db.get(AppSetting, key))]
    if not rows:
        return False
    if not s.cloudflare_api_token:
        log.warning("Token Cloudflare di database tidak dipakai lagi. Isi CP_CLOUDFLARE_API_TOKEN di .env, "
                    "lalu jalankan lagi server; token lama dihapus setelah itu.")
        return False
    for row in rows:
        db.delete(row)
    return True
