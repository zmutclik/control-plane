"""Model database.

Alur data:
  Agent  --lapor-->  Node + Container (+ Route sumber "label")
  Admin  --edit--->  Route (sumber "manual", atau label yang di-override)
  Server --build-->  dynamic config Traefik per node  --> diambil agent
  Server --sync--->  DnsRecord (Cloudflare / Pi-hole)
"""
from datetime import UTC, date, datetime

from sqlalchemy import JSON, Boolean, Column, Date, DateTime, ForeignKey, Integer, String, Table, Text, UniqueConstraint, false, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class Node(Base):
    """Satu VM/host yang menjalankan agent + Traefik."""

    __tablename__ = "nodes"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), default="approved")  # approved | pending | disabled
    # Agent lain mendaftar dengan nama node ini. Node lama tetap jalan sampai admin menyetujui penggantinya.
    claim_token_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")
    claim_from: Mapped[str] = mapped_column(String(64), default="", server_default="")  # alamat pengirimnya
    internal_ip: Mapped[str] = mapped_column(String(64), default="")
    public_ip: Mapped[str] = mapped_column(String(64), default="")
    # IP override dari admin (kosong = pakai hasil deteksi agent)
    internal_ip_override: Mapped[str] = mapped_column(String(64), default="")
    public_ip_override: Mapped[str] = mapped_column(String(64), default="")
    docker_network: Mapped[str] = mapped_column(String(255), default="")
    host_info: Mapped[dict] = mapped_column(JSON, default=dict)
    # middleware yang didefinisikan lewat label container di node ini
    label_middlewares: Mapped[dict] = mapped_column(JSON, default=dict)
    agent_version: Mapped[str] = mapped_column(String(50), default="")
    config_hash: Mapped[str] = mapped_column(String(64), default="")
    config_applied_hash: Mapped[str] = mapped_column(String(64), default="")
    # Permintaan update Traefik dari admin (JSON: version, id, by, at), diambil agent lewat jawaban laporannya
    traefik_request: Mapped[str] = mapped_column(String(255), default="", server_default="")
    # Cloudflare Tunnel milik node ini, dibuat control-plane. Token dienkripsi seperti private key sertifikat.
    # tunnel_enabled False dengan tunnel_id terisi: tunnel menunggu dihapus di Cloudflare (lihat tunnel.sync_tunnels)
    tunnel_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    tunnel_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    tunnel_name: Mapped[str] = mapped_column(String(255), default="", server_default="")
    tunnel_token: Mapped[str] = mapped_column(String(2048), default="", server_default="")
    tunnel_config_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")  # ingress terakhir terkirim
    tunnel_error: Mapped[str] = mapped_column(String(500), default="", server_default="")
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    containers: Mapped[list["Container"]] = relationship(
        back_populates="node", cascade="all, delete-orphan", order_by="Container.name"
    )
    routes: Mapped[list["Route"]] = relationship(
        back_populates="node", cascade="all, delete-orphan", order_by="Route.name"
    )

    @property
    def claim(self) -> str:
        """Penanda permintaan ganti agent, supaya admin hanya menyetujui permintaan yang ia lihat."""
        return self.claim_token_hash[:16]

    @property
    def effective_internal_ip(self) -> str:
        return self.internal_ip_override or self.internal_ip

    @property
    def host_ips(self) -> list[dict[str, str]]:
        """IP milik VM menurut agent: [{"iface": "eth0", "ip": "10.0.0.11"}]. Kosong bila agent versi lama."""
        ips = (self.host_info or {}).get("ips")
        if not isinstance(ips, list):
            return []
        return [{"iface": str(i.get("iface", "")), "ip": str(i["ip"])} for i in ips if isinstance(i, dict) and i.get("ip")]

    def web_port(self, tls: bool) -> int:
        """Port Traefik di VM menurut agent. Agent versi lama tidak melaporkannya dan selalu memakai 80/443."""
        port = (self.host_info or {}).get("https_port" if tls else "http_port")
        return port if type(port) is int and 0 < port < 65536 else (443 if tls else 80)

    @property
    def effective_public_ip(self) -> str:
        return self.public_ip_override or self.public_ip

    @property
    def tunnel_port(self) -> int:
        """Port entrypoint cp-tunnel Traefik (hanya di 127.0.0.1) menurut agent. 0 bila belum ada."""
        port = (self.host_info or {}).get("tunnel_port")
        return port if type(port) is int and 0 < port < 65536 else 0

    @property
    def tunnel_supported(self) -> bool:
        """Agent bisa menjalankan cloudflared."""
        return "tunnel" in ((self.host_info or {}).get("features") or [])

    @property
    def tunnel_on(self) -> bool:
        """Tunnel aktif dan Traefik punya entrypoint untuknya: route tunnel dikirim ke Traefik dan Cloudflare."""
        return self.tunnel_enabled and bool(self.tunnel_id) and self.tunnel_supported and self.tunnel_port > 0

    @property
    def tunnel_target(self) -> str:
        """Isi CNAME untuk hostname yang lewat tunnel ini."""
        return f"{self.tunnel_id}.cfargotunnel.com" if self.tunnel_id else ""


class Container(Base):
    """Container yang dilaporkan agent (otomatis, tidak perlu didaftarkan manual)."""

    __tablename__ = "containers"
    __table_args__ = (UniqueConstraint("node_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"))
    container_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(255))
    image: Mapped[str] = mapped_column(String(512), default="")
    state: Mapped[str] = mapped_column(String(32), default="")
    labels: Mapped[dict] = mapped_column(JSON, default=dict)
    # [{"private": 80, "public": 8080, "protocol": "tcp"}]  public=None bila tidak di-publish
    ports: Mapped[list] = mapped_column(JSON, default=list)
    # {"proxy": "172.18.0.5"}
    networks: Mapped[dict] = mapped_column(JSON, default=dict)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    node: Mapped[Node] = relationship(back_populates="containers")


class Route(Base):
    """Satu router Traefik + service tujuannya."""

    __tablename__ = "routes"
    __table_args__ = (UniqueConstraint("node_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    source: Mapped[str] = mapped_column(String(20), default="manual")  # label | manual | node (DNS node)
    # True = sudah diedit di server; label container tidak akan menimpa lagi
    overridden: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    rule: Mapped[str] = mapped_column(Text)
    entrypoints: Mapped[list] = mapped_column(JSON, default=list)
    middlewares: Mapped[list] = mapped_column(JSON, default=list)
    priority: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tls: Mapped[bool] = mapped_column(Boolean, default=True)
    cert_resolver: Mapped[str] = mapped_column(String(100), default="")

    # Tujuan: target_url langsung, ATAU container + port (di-resolve saat build config)
    target_url: Mapped[str] = mapped_column(String(512), default="")
    container_name: Mapped[str] = mapped_column(String(255), default="")
    container_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scheme: Mapped[str] = mapped_column(String(10), default="http")
    pass_host_header: Mapped[bool] = mapped_column(Boolean, default=True)
    # Tujuan https dengan sertifikat buatan sendiri (mis. Proxmox): Traefik tidak memeriksa sertifikatnya
    skip_tls_verify: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Daftar akses (IP yang diizinkan dan/atau login). Tidak bisa dihapus selama masih dipakai route
    access_list_id: Mapped[int | None] = mapped_column(ForeignKey("access_lists.id"), nullable=True)

    # DNS
    dns_internal: Mapped[bool] = mapped_column(Boolean, default=False)  # -> Pi-hole, hanya bila dipilih
    # Cloudflare: paling banyak satu yang True (lihat cf_target)
    dns_public: Mapped[bool] = mapped_column(Boolean, default=False)    # -> IP publik node
    dns_private: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())  # -> IP internal node
    dns_tunnel: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())  # -> Cloudflare Tunnel node
    # Hanya berlaku bila dns_private: Traefik menolak pengunjung di luar CP_PRIVATE_RANGES
    private_restrict: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    dns_proxied: Mapped[bool | None] = mapped_column(Boolean, nullable=True)  # None = default

    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    node: Mapped[Node] = relationship(back_populates="routes")
    access_list: Mapped["AccessList | None"] = relationship(back_populates="routes")

    @property
    def has_target(self) -> bool:
        """False hanya untuk route DNS node yang belum diberi tujuan: DNS saja, tidak dikirim ke Traefik."""
        return bool(self.target_url or self.container_name)

    @property
    def cf_target(self) -> str:
        """Tujuan record Cloudflare: "private", "tunnel", "public", atau "none"."""
        return "private" if self.dns_private else "tunnel" if self.dns_tunnel else "public" if self.dns_public else "none"

    @property
    def cf_ip(self) -> str:
        """IP untuk record Cloudflare. Kosong bila tidak diminta atau IP node belum diketahui."""
        return {"private": self.node.effective_internal_ip, "public": self.node.effective_public_ip}.get(self.cf_target, "")


class AccessList(Base):
    """Pembatasan akses route: IP yang diizinkan (sisanya ditolak) dan/atau login (basic auth)."""

    __tablename__ = "access_lists"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    # True: cukup salah satu (IP diizinkan ATAU login benar). False: keduanya harus terpenuhi
    satisfy_any: Mapped[bool] = mapped_column(Boolean, default=False)
    # True: header Authorization ikut diteruskan ke aplikasi
    pass_auth: Mapped[bool] = mapped_column(Boolean, default=False)
    # [{"username": "admin", "hash": "$apr1$..."}], password tidak pernah disimpan apa adanya
    users: Mapped[list] = mapped_column(JSON, default=list)
    # IP atau subnet yang diizinkan, mis. ["10.0.0.0/8", "192.168.1.5"]. Selain itu ditolak
    allow: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    routes: Mapped[list[Route]] = relationship(back_populates="access_list", order_by=Route.name)

    @property
    def usernames(self) -> list[str]:
        return [u["username"] for u in self.users or []]


class Middleware(Base):
    """Middleware Traefik global (dikirim ke semua node)."""

    __tablename__ = "middlewares"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    # Isi persis seperti di YAML Traefik, mis. {"redirectScheme": {"scheme": "https"}}
    config: Mapped[dict] = mapped_column(JSON, default=dict)


# Node yang diizinkan menerima sertifikat (beserta private key-nya)
certificate_nodes = Table(
    "certificate_nodes", Base.metadata,
    Column("certificate_id", ForeignKey("certificates.id", ondelete="CASCADE"), primary_key=True),
    Column("node_id", ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True),
)


class Certificate(Base):
    """Sertifikat TLS milik sendiri (dibeli dari CA), dikirim hanya ke node yang diizinkan."""

    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    cert_pem: Mapped[str] = mapped_column(Text)
    key_pem: Mapped[str] = mapped_column(Text)  # lihat certs.encrypt_key; jangan pernah ditampilkan
    domains: Mapped[list] = mapped_column(JSON, default=list)
    issuer: Mapped[str] = mapped_column(String(255), default="")
    fingerprint: Mapped[str] = mapped_column(String(64), default="")
    chain_complete: Mapped[bool] = mapped_column(Boolean, default=True)
    not_before: Mapped[datetime] = mapped_column(DateTime)
    not_after: Mapped[datetime] = mapped_column(DateTime)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    nodes: Mapped[list[Node]] = relationship(secondary=certificate_nodes, order_by=Node.name)

    @property
    def node_names(self) -> list[str]:
        return [n.name for n in self.nodes]


acme_order_nodes = Table(
    "acme_order_nodes", Base.metadata,
    Column("order_id", ForeignKey("acme_orders.id", ondelete="CASCADE"), primary_key=True),
    Column("node_id", ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True),
)


class AcmeOrder(Base):
    """Permintaan sertifikat Let's Encrypt. Setelah terbit, menunjuk ke Certificate yang diperpanjang otomatis."""

    __tablename__ = "acme_orders"

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int | None] = mapped_column(ForeignKey("certificates.id", ondelete="CASCADE"), nullable=True)
    domains: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | running | issued | error
    last_error: Mapped[str] = mapped_column(Text, default="")
    failures: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    certificate: Mapped[Certificate | None] = relationship()
    # tujuan awal; setelah terbit yang berlaku adalah Certificate.nodes
    nodes: Mapped[list[Node]] = relationship(secondary=acme_order_nodes, order_by=Node.name)


class AppSetting(Base):
    """Pengaturan dari UI (lihat app_settings.py)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class DnsRecord(Base):
    """Record DNS yang DIBUAT dan DIMILIKI control-plane (untuk rekonsiliasi aman)."""

    __tablename__ = "dns_records"
    __table_args__ = (UniqueConstraint("provider", "name", "type"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))  # cloudflare | pihole
    name: Mapped[str] = mapped_column(String(255))
    type: Mapped[str] = mapped_column(String(10), default="A")
    content: Mapped[str] = mapped_column(String(255))
    proxied: Mapped[bool] = mapped_column(Boolean, default=False)
    external_id: Mapped[str] = mapped_column(String(128), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class DnsEntry(Base):
    """DNS tambahan untuk server tanpa agent: hostname -> IP, diisi admin. Hostname ini tidak bisa diminta node."""

    __tablename__ = "dns_entries"

    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True)
    ip: Mapped[str] = mapped_column(String(64))
    pihole: Mapped[bool] = mapped_column(Boolean, default=True)
    cloudflare: Mapped[bool] = mapped_column(Boolean, default=False)
    proxied: Mapped[bool] = mapped_column(Boolean, default=False)  # hanya untuk IP publik
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class HostnameOwner(Base):
    """Node yang berhak atas DNS sebuah hostname. Node lain tidak bisa merebutnya lewat label container."""

    __tablename__ = "hostname_owners"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)  # cloudflare | pihole
    name: Mapped[str] = mapped_column(String(255), primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"))


class DnsTrafficDay(Base):
    """Jumlah query DNS per hari (00.00 jam lokal server). name kosong = semua query penyedia itu."""

    __tablename__ = "dns_traffic_days"
    __table_args__ = (UniqueConstraint("day", "provider", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    day: Mapped[date] = mapped_column(Date, index=True)
    provider: Mapped[str] = mapped_column(String(32))  # pihole | cloudflare
    name: Mapped[str] = mapped_column(String(255), default="")
    count: Mapped[int] = mapped_column(Integer, default=0)
    complete: Mapped[bool] = mapped_column(Boolean, default=False)  # False = hari ini, masih bertambah


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(100))  # admin | agent:<node> | dns-sync
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")
