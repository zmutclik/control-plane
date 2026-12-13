"""control-plane server: pusat konfigurasi Traefik + sync DNS (Cloudflare & Pi-hole)."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .api import admin, agent
from .config import get_settings
from .db import SessionLocal, init_db
from .dns.sync import DnsSyncWorker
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
    worker = DnsSyncWorker(SessionLocal, s.dns_sync_interval)
    worker.start()
    yield
    worker.stop()


app = FastAPI(title="control-plane", version=__version__, lifespan=lifespan)
app.include_router(agent.router)
app.include_router(admin.router)
app.include_router(web.router)


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok", "version": __version__}
