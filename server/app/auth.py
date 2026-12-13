"""Login UI & Admin API: dua akun tetap (admin, operator), password dari env.

UI memakai form login + cookie sesi yang ditandatangani. API menerima cookie itu atau HTTP Basic (untuk curl/skrip).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy.orm import Session

from . import app_settings
from .config import get_settings
from .db import get_db

COOKIE = "cp_session"
SESSION_SECONDS = 7 * 86400
_SESSION_KEY = "session_key"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_basic = HTTPBasic(realm="control-plane", auto_error=False)


@dataclass(frozen=True)
class Principal:
    username: str  # admin | operator

    @property
    def is_admin(self) -> bool:
        return self.username == "admin"


def _password_of(username: str) -> str:
    """Password akun dari env. Kosong = akun tidak bisa dipakai."""
    s = get_settings()
    return {"admin": s.admin_password, "operator": s.operator_password}.get(username, "")


def check_password(username: str, password: str) -> Principal | None:
    username = username.strip().lower()
    expected = _password_of(username)
    ok = secrets.compare_digest(password.encode(), expected.encode())
    return Principal(username) if ok and expected else None


# ---------- cookie sesi: "<akun>.<kedaluwarsa>.<tanda tangan>" ----------
def ensure_session_key(db: Session) -> None:
    """Kunci acak disimpan di database, supaya login tidak hilang saat server restart."""
    if not app_settings.get(db, _SESSION_KEY):
        app_settings.put(db, _SESSION_KEY, secrets.token_hex(32), secret=True)
        db.commit()


def _sign(db: Session, username: str, expires: str) -> str:
    # Password ikut menjadi bagian kunci: mengganti password mengakhiri semua sesi akun itu
    key = hashlib.sha256(f"{app_settings.get(db, _SESSION_KEY)}:{_password_of(username)}".encode()).digest()
    return hmac.new(key, f"{username}.{expires}".encode(), hashlib.sha256).hexdigest()


def new_session(db: Session, me: Principal) -> str:
    expires = str(int(time.time()) + SESSION_SECONDS)
    return f"{me.username}.{expires}.{_sign(db, me.username, expires)}"


def read_session(db: Session, cookie: str | None) -> Principal | None:
    parts = (cookie or "").split(".")
    if len(parts) != 3:
        return None
    username, expires, sig = parts
    if not _password_of(username) or not app_settings.get(db, _SESSION_KEY):
        return None
    if not secrets.compare_digest(sig.encode(), _sign(db, username, expires).encode()):
        return None
    return Principal(username) if int(expires) > time.time() else None


# ---------- dependency ----------
def reject_cross_site(request: Request) -> None:
    """Browser mengirim login otomatis, jadi tolak form yang dikirim dari situs lain (CSRF)."""
    origin = request.headers.get("origin")
    if request.method not in _SAFE_METHODS and origin and urlsplit(origin).netloc != request.headers.get("host"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "permintaan dari situs lain ditolak")


def _login(
    request: Request, creds: HTTPBasicCredentials | None = Depends(_basic), db: Session = Depends(get_db),
) -> Principal:
    reject_cross_site(request)
    is_api = request.url.path.startswith("/api/")
    me = check_password(creds.username, creds.password) if is_api and creds else read_session(db, request.cookies.get(COOKIE))
    if me is None:
        if is_api:  # tanpa WWW-Authenticate, supaya browser tidak memunculkan kotak login bawaannya
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "login salah atau belum login")
        back = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        target = f"/login?next={quote(back)}" if request.method == "GET" and back != "/" else "/login"
        raise HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": target})
    request.state.user = me
    return me


def require_login(me: Principal = Depends(_login)) -> str:
    """Admin atau operator."""
    return me.username


def require_admin(me: Principal = Depends(_login)) -> str:
    """Hanya admin."""
    if not me.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "hanya admin yang boleh melakukan ini")
    return me.username
