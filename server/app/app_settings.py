"""Pengaturan yang diisi lewat UI dan disimpan di database. Nilai rahasia dienkripsi."""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from .certs import decrypt_key, encrypt_key
from .config import Settings
from .models import AppSetting

CF_TOKEN = "cloudflare_token"
CF_ZONES = "cloudflare_zones"          # daftar zone saat token diperiksa, untuk ditampilkan
CF_DNS_SYNC = "cloudflare_dns_sync"    # "1" = token UI juga dipakai untuk record DNS route
ACME_EMAIL = "acme_email"


def get(db: Session, key: str, default: str = "") -> str:
    row = db.get(AppSetting, key)
    return decrypt_key(row.value) if row else default


def put(db: Session, key: str, value: str, secret: bool = False) -> None:
    row = db.get(AppSetting, key) or AppSetting(key=key)
    row.value = encrypt_key(value) if secret else value
    db.add(row)


def drop(db: Session, *keys: str) -> None:
    for key in keys:
        if row := db.get(AppSetting, key):
            db.delete(row)


def cloudflare_cert_token(db: Session, s: Settings) -> str:
    """Token untuk challenge sertifikat: yang diisi di UI, atau dari env."""
    return get(db, CF_TOKEN) or s.cloudflare_api_token


def cloudflare_dns_token(db: Session, s: Settings) -> str:
    """Token untuk sync record publik. Token UI hanya dipakai bila admin menyalakannya."""
    if get(db, CF_DNS_SYNC) == "1" and (token := get(db, CF_TOKEN)):
        return token
    return s.cloudflare_api_token


def cloudflare_zones(db: Session) -> list[str]:
    return json.loads(get(db, CF_ZONES, "[]"))
