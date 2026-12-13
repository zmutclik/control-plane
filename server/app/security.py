import hashlib
import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBasic, HTTPBasicCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import Node

_basic = HTTPBasic(realm="control-plane")
_bearer = HTTPBearer(auto_error=False)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def require_admin(creds: HTTPBasicCredentials = Depends(_basic)) -> str:
    s = get_settings()
    ok_user = secrets.compare_digest(creds.username.encode(), s.admin_user.encode())
    ok_pass = secrets.compare_digest(creds.password.encode(), s.admin_password.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "login salah", headers={"WWW-Authenticate": "Basic"})
    return creds.username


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
    node = db.scalar(select(Node).where(Node.token_hash == hash_token(creds.credentials)))
    if node is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "token node tidak dikenal")
    if node.status == "disabled":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "node dinonaktifkan")
    return node
