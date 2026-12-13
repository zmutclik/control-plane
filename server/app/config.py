"""Konfigurasi server dari environment variable (prefix CP_)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CP_", env_file=".env", extra="ignore")

    # Database: SQLite untuk lab, PostgreSQL untuk produksi
    # contoh: postgresql+psycopg://cp:pass@db:5432/control_plane
    database_url: str = "sqlite:///./data/control-plane.db"

    # Login admin (Web UI + Admin API, HTTP Basic)
    admin_user: str = "admin"
    admin_password: str = "change-me"

    # Token pendaftaran agent: satu token yang sama dipasang di semua agent.
    enroll_token: str = "change-me-enroll"
    # True  = node baru langsung aktif (tanpa pendaftaran manual)
    # False = node baru berstatus "pending" sampai di-approve di UI
    auto_approve: bool = True

    # Agent dianggap offline bila tidak lapor selama N detik
    node_offline_after: int = 60

    # Default untuk route hasil label/manual
    default_entrypoints: str = "websecure"
    default_cert_resolver: str = ""  # mis. "letsencrypt"; kosong = tls tanpa resolver

    # ---------- DNS sync ----------
    dns_sync_interval: int = 60          # detik
    dns_dry_run: bool = False            # True = hanya log rencana, tidak mengubah apa pun
    dns_delete_stale: bool = True        # hapus record milik control-plane yang tidak dipakai lagi
    dns_adopt_existing: bool = False     # ambil alih record yang sudah ada (dibuat manual)

    # Cloudflare (DNS publik)
    cloudflare_api_token: str = ""
    cloudflare_proxied_default: bool = False
    cloudflare_ttl: int = 1              # 1 = auto

    # Pi-hole v6 (DNS internal)
    pihole_url: str = ""                 # mis. http://192.168.1.2
    pihole_password: str = ""            # password web / app password
    pihole_verify_tls: bool = True


@lru_cache
def get_settings() -> Settings:
    return Settings()
