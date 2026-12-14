import hashlib
import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import Node

_bearer = HTTPBearer(auto_error=False)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def require_enroll_token(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> None:
    expected = get_settings().enroll_token
    if not creds or not secrets.compare_digest(creds.credentials.encode(), expected.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "enroll token salah")


def require_node(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> Node:
    if not creds:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "token node diperlukan")
    hashed = hash_token(creds.credentials)
    node = db.scalar(select(Node).where(Node.token_hash == hashed))
    if node is None:
        if db.scalar(select(Node.id).where(Node.claim_token_hash == hashed)):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "nama node sudah dipakai, menunggu persetujuan admin di server")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "token node tidak dikenal")
    if node.status == "disabled":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "node dinonaktifkan")
    db.commit()  # lepaskan koneksi, lihat get_db
    return node
