"""Form login dan keluar."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from ..auth import COOKIE, SESSION_SECONDS, check_password, new_session, read_session, reject_cross_site
from ..db import get_db
from .routes import templates

router = APIRouter(include_in_schema=False)


def _safe_next(url: str) -> str:
    """Hanya path di server ini, supaya link login tidak bisa mengarahkan ke situs lain."""
    ok = url.startswith("/") and not url.startswith("//") and "\\" not in url and url.isprintable()
    return url if ok else "/"


@router.get("/login")
def login_page(request: Request, next: str = "/", db: Session = Depends(get_db)):
    if read_session(db, request.cookies.get(COOKIE)):
        return RedirectResponse(_safe_next(next), status_code=303)
    return templates.TemplateResponse(request, "login.html", {"next": _safe_next(next), "username": ""})


@router.post("/login", dependencies=[Depends(reject_cross_site)])
def login(
    request: Request, username: str = Form(""), password: str = Form(""), next: str = Form("/"),
    db: Session = Depends(get_db),
):
    me = check_password(username, password)
    if me is None:
        return templates.TemplateResponse(request, "login.html", {
            "next": _safe_next(next), "username": username, "login_error": "Nama pengguna atau password salah."}, status_code=401)
    res = RedirectResponse(_safe_next(next), status_code=303)
    https = "https" in (request.url.scheme, request.headers.get("x-forwarded-proto"))
    res.set_cookie(COOKIE, new_session(db, me), max_age=SESSION_SECONDS, httponly=True, samesite="lax", secure=https)
    return res


@router.post("/logout", dependencies=[Depends(reject_cross_site)])
def logout():
    res = RedirectResponse("/login", status_code=303)
    res.delete_cookie(COOKIE)
    return res
