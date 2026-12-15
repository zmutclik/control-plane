"""Konfigurasi server dari environment variable (prefix CP_)."""
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CP_", env_file=".env", extra="ignore")

    # Database: SQLite (bawaan). PostgreSQL eksternal tetap bisa, contoh: postgresql+psycopg://cp:pass@db:5432/control_plane
    database_url: str = "sqlite:///./data/control-plane.db"

    # Login UI & Admin API: dua akun tetap, "admin" dan "operator". Hanya password-nya yang diatur di sini.
    admin_password: str = "change-me"
    operator_password: str = ""  # kosong = akun operator dimatikan

    # Token pendaftaran agent: satu token yang sama dipasang di semua agent.
    enroll_token: str = "change-me-enroll"
    # True  = node baru langsung aktif (tanpa pendaftaran manual)
    # False = node baru berstatus "pending" sampai di-approve di UI
    auto_approve: bool = True

    # Mengenkripsi private key sertifikat di database. Wajib diisi, server menolak start bila kosong.
    secret_key: str = ""

    # Riwayat yang lebih tua dari N hari dihapus; 0 = disimpan selamanya
    audit_keep_days: int = 365

    # Agent dianggap offline bila tidak lapor selama N detik
    node_offline_after: int = 60

    # Default untuk route hasil label/manual
    default_entrypoints: str = "websecure"
    default_cert_resolver: str = ""  # mis. "letsencrypt"; kosong = tls tanpa resolver

    # ---------- DNS sync ----------
    dns_sync_interval: int = 60          # detik
    dns_dry_run: bool = False            # True = hanya log rencana, tidak mengubah apa pun
    dns_delete_stale: bool = True        # hapus record milik control-plane yang tidak dipakai lagi
    dns_delete_delay: int = 600          # tunggu N detik sebelum menghapus, supaya container yang dibuat ulang aman
    dns_adopt_existing: bool = False     # ambil alih record yang sudah ada (dibuat manual)

    # IP pengunjung yang boleh membuka route Private (LAN, Tailscale, IPv6 lokal)
    private_ranges: str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10"

    # Cloudflare. Token hanya dari sini, tidak pernah disimpan di database
    cloudflare_api_token: str = ""
    cloudflare_dns_sync: bool = True     # False = token hanya untuk sertifikat Let's Encrypt
    cloudflare_proxied_default: bool = False
    cloudflare_ttl: int = 1              # 1 = auto
    # Akun untuk Cloudflare Tunnel (token perlu izin Account > Cloudflare Tunnel: Edit). Kosong = dicari dari token,
    # berhasil bila token hanya punya satu akun
    cloudflare_account_id: str = ""

    # ---------- Let's Encrypt ----------
    acme_directory: str = "https://acme-v02.api.letsencrypt.org/directory"
    acme_dns_wait: int = 20              # detik menunggu record TXT tersebar

    # Pi-hole v6 (DNS internal)
    pihole_url: str = ""                 # mis. http://192.168.1.2
    pihole_password: str = ""            # password web / app password
    pihole_verify_tls: bool = True
    # Domain yang boleh diterbitkan lewat label container, pisahkan dengan koma. Kosong = tidak ada.
    # Route yang dibuat atau diedit di server tidak dibatasi.
    pihole_domains: str = ""
    # DNS node seperti MagicDNS: <nama-node>.<domain> -> IP internal node, di Pi-hole dan Cloudflare. Kosong = mati
    node_dns_domain: str = ""

    # Trafik DNS harian (hari dihitung 00.00 jam lokal server), disimpan N hari
    traffic_keep_days: int = 92

    # ---------- Telegram ----------
    telegram_bot_token: str = ""         # dari @BotFather; kosong = bot dimatikan
    telegram_chat_id: str = ""           # chat yang dilayani, pisahkan dengan koma
    backup_interval_days: int = 7        # kirim cadangan tiap N hari; 0 = hanya saat diminta

    # Cek rilis Traefik di GitHub sekali sehari dan kabarkan bila ada versi baru. Tidak pernah memasang sendiri
    traefik_release_check: bool = True

    @field_validator("cloudflare_api_token", "cloudflare_account_id")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()

    def pihole_allows(self, host: str) -> bool:
        domains = (d.strip().lower().lstrip("*.").rstrip(".") for d in self.pihole_domains.split(","))
        return any(host == d or host.endswith("." + d) for d in domains if d)

    @property
    def node_dns_zone(self) -> str:
        """CP_NODE_DNS_DOMAIN yang sudah dirapikan; kosong bila tidak diisi atau bukan domain yang sah."""
        from .validate import is_hostname

        d = self.node_dns_domain.strip().strip(".").lower()
        return d if d and is_hostname(d) else ""

    @property
    def cloudflare_dns_on(self) -> bool:
        return bool(self.cloudflare_api_token and self.cloudflare_dns_sync)


# Nilai bawaan di atas dan contoh di deploy/server/.env.example
_PLACEHOLDERS = {"change-me", "change-me-enroll", "ganti-password-admin", "ganti-password-operator", "ganti-dengan-token-panjang"}


def require_own_secrets(s: Settings) -> None:
    """Server tidak boleh jalan dengan rahasia yang kosong atau yang tertulis di repo."""
    problems = []
    for name in ("admin_password", "operator_password", "enroll_token", "secret_key"):
        value = getattr(s, name).strip()
        if value in _PLACEHOLDERS:
            problems.append(f"CP_{name.upper()} belum diganti dari nilai bawaan atau contoh")
        elif not value and name != "operator_password":  # operator kosong = akunnya sengaja dimatikan
            problems.append(f"CP_{name.upper()} masih kosong")
    if problems:
        raise RuntimeError(f"{'; '.join(problems)}. Isi di .env, lalu jalankan lagi server.")


@lru_cache
def get_settings() -> Settings:
    return Settings()
