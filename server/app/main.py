"""control-plane server: pusat konfigurasi Traefik + sync DNS (Cloudflare & Pi-hole)."""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from . import __version__, installer
from .acme_worker import AcmeWorker
from .api import admin, agent
from .auth import ensure_session_key
from .certs import decrypt_key
from .config import get_settings
from .db import SessionLocal, init_db
from .dns.sync import DnsSyncWorker
from .models import AppSetting, Certificate
from .telegram import TelegramBot
from .web import login
from .web import routes as web

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("control-plane")


@asynccontextmanager
async def lifespan(_: FastAPI):
    s = get_settings()
    init_db()
    if s.admin_password == "change-me" or s.enroll_token == "change-me-enroll":
        log.warning("CP_ADMIN_PASSWORD / CP_ENROLL_TOKEN masih default, segera ganti!")
    # Berhenti di sini bila CP_SECRET_KEY salah: agent tetap memakai config terakhir yang masih benar
    with SessionLocal() as db:
        for stored in db.scalars(select(Certificate.key_pem)):
            decrypt_key(stored)
        for stored in db.scalars(select(AppSetting.value)):
            decrypt_key(stored)
        ensure_session_key(db)
    worker = DnsSyncWorker(SessionLocal, s.dns_sync_interval)
    worker.start()
    acme = AcmeWorker(SessionLocal)
    acme.start()
    bot = TelegramBot(SessionLocal, s) if s.telegram_bot_token and s.telegram_chat_id else None
    if bot:
        bot.start()
    yield
    if bot:
        bot.stop()
    acme.stop()
    worker.stop()


app = FastAPI(title="control-plane", version=__version__, lifespan=lifespan)
app.include_router(agent.router)
app.include_router(admin.router)
app.include_router(installer.router)
app.include_router(login.router)
app.include_router(web.router)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static")


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok", "version": __version__}
