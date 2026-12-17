"""Halaman depan, form login, dan keluar."""
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from ..auth import COOKIE, SESSION_SECONDS, attempt_login, new_session, read_session, reject_cross_site
from ..db import get_db
from .routes import _host_urls, dashboard, templates

router = APIRouter(include_in_schema=False)


def _safe_next(url: str) -> str:
    """Hanya path di server ini, supaya link login tidak bisa mengarahkan ke situs lain."""
    ok = url.startswith("/") and not url.startswith("//") and "\\" not in url and url.isprintable()
    return url if ok else "/"


@router.get("/")
def home(request: Request, db: Session = Depends(get_db)):
    """Dashboard bila sudah login, selain itu daftar alamat aplikasi."""
    if me := read_session(db, request.cookies.get(COOKIE)):
        request.state.user, request.state.db = me, db
        return dashboard(request, db)
    return templates.TemplateResponse(request, "landing.html", {"links": sorted(_host_urls(db, managed=True).items())})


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
    error, code, headers = "Nama pengguna atau password salah.", 401, None
    try:
        me = attempt_login(db, request, username, password)
    except HTTPException as e:
        me, error, code, headers = None, e.detail, e.status_code, e.headers
    if me is None:
        return templates.TemplateResponse(request, "login.html", {
            "next": _safe_next(next), "username": username, "login_error": error}, status_code=code, headers=headers)
    res = RedirectResponse(_safe_next(next), status_code=303)
    https = "https" in (request.url.scheme, request.headers.get("x-forwarded-proto"))
    res.set_cookie(COOKIE, new_session(db, me), max_age=SESSION_SECONDS, httponly=True, samesite="lax", secure=https)
    return res


@router.post("/logout", dependencies=[Depends(reject_cross_site)])
def logout():
    res = RedirectResponse("/login", status_code=303)
    res.delete_cookie(COOKIE)
    return res
