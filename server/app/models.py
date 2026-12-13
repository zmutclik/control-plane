"""Model database.

Alur data:
  Agent  --lapor-->  Node + Container (+ Route sumber "label")
  Admin  --edit--->  Route (sumber "manual", atau label yang di-override)
  Server --build-->  dynamic config Traefik per node  --> diambil agent
  Server --sync--->  DnsRecord (Cloudflare / Pi-hole)
"""
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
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
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    containers: Mapped[list["Container"]] = relationship(
        back_populates="node", cascade="all, delete-orphan", order_by="Container.name"
    )
    routes: Mapped[list["Route"]] = relationship(
        back_populates="node", cascade="all, delete-orphan", order_by="Route.name"
    )

    @property
    def effective_internal_ip(self) -> str:
        return self.internal_ip_override or self.internal_ip

    @property
    def effective_public_ip(self) -> str:
        return self.public_ip_override or self.public_ip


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
    source: Mapped[str] = mapped_column(String(20), default="manual")  # label | manual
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

    # DNS
    dns_internal: Mapped[bool] = mapped_column(Boolean, default=True)   # -> Pi-hole
    dns_public: Mapped[bool] = mapped_column(Boolean, default=False)    # -> Cloudflare
    dns_proxied: Mapped[bool | None] = mapped_column(Boolean, nullable=True)  # None = default

    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    node: Mapped[Node] = relationship(back_populates="routes")


class Middleware(Base):
    """Middleware Traefik global (dikirim ke semua node)."""

    __tablename__ = "middlewares"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    # Isi persis seperti di YAML Traefik, mis. {"redirectScheme": {"scheme": "https"}}
    config: Mapped[dict] = mapped_column(JSON, default=dict)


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


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(100))  # admin | agent:<node> | dns-sync
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")
