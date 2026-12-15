"""control-plane server: pusat konfigurasi Traefik + sync DNS (Cloudflare & Pi-hole)."""
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from . import __version__, app_settings, installer
from .acme_worker import AcmeWorker
from .api import admin, agent
from .auth import ensure_session_key, require_login
from .certs import decrypt_key
from .config import get_settings, require_own_secrets
from .db import SessionLocal, init_db
from .dns.sync import DnsSyncWorker, ensure_node_routes
from .dns.traffic import TrafficLogger
from .inventory import audit
from .models import AppSetting, Certificate, Node
from .telegram import TelegramBot
from .traefik_version import ReleaseChecker
from .web import login
from .web import routes as web

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(_: FastAPI):
    s = get_settings()
    require_own_secrets(s)
    init_db()
    # Berhenti di sini bila CP_SECRET_KEY salah: agent tetap memakai config terakhir yang masih benar
    with SessionLocal() as db:
        for stored in db.scalars(select(Certificate.key_pem)):
            decrypt_key(stored)
        for stored in db.scalars(select(AppSetting.value)):
            decrypt_key(stored)
        for stored in db.scalars(select(Node.tunnel_token).where(Node.tunnel_token != "")):
            decrypt_key(stored)
        ensure_session_key(db)
        if app_settings.purge_cloudflare(db, s):
            audit(db, "server", "cloudflare.purge", "token di database dihapus, sekarang dari CP_CLOUDFLARE_API_TOKEN")
            db.commit()
        ensure_node_routes(db, s)  # tanpa menunggu sync DNS pertama
        db.commit()
    worker = DnsSyncWorker(SessionLocal, s.dns_sync_interval)
    worker.start()
    acme = AcmeWorker(SessionLocal)
    acme.start()
    bot = TelegramBot(SessionLocal, s) if s.telegram_bot_token and s.telegram_chat_id else None
    if bot:
        bot.start()
    releases = ReleaseChecker(SessionLocal) if s.traefik_release_check else None
    if releases:
        releases.start()
    traffic = TrafficLogger(SessionLocal, s) if (s.pihole_url and s.pihole_password) or s.cloudflare_api_token else None
    if traffic:
        traffic.start()
    yield
    if traffic:
        traffic.stop()
    if releases:
        releases.stop()
    if bot:
        bot.stop()
    acme.stop()
    worker.stop()


# Isi request dibaca sebelum login diperiksa, jadi ukurannya harus dibatasi di sini.
# Cukup untuk laporan node dengan ratusan container. Impor cadangan punya batas sendiri.
MAX_BODY = 2 * 1024 * 1024

app = FastAPI(title="control-plane", version=__version__, lifespan=lifespan, max_body_size=MAX_BODY,
              openapi_url=None, docs_url=None, redoc_url=None)  # bawaannya terbuka untuk umum, diganti di bawah
app.include_router(agent.router)
app.include_router(admin.router)
app.include_router(installer.router)
app.include_router(login.router)
app.include_router(web.router)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static")


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, e: RequestValidationError):
    """Sama seperti bawaan FastAPI, tetapi ditulis sebagai ASCII: isian yang ditolak bisa tidak sah sebagai UTF-8."""
    return Response(json.dumps({"detail": jsonable_encoder(e.errors())}), 422, media_type="application/json")


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok", "version": __version__}


@app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(require_login)])
def openapi_schema():
    return app.openapi()


@app.get("/docs", include_in_schema=False, dependencies=[Depends(require_login)])
def api_docs():
    return get_swagger_ui_html(openapi_url="/openapi.json", title="control-plane API")
