import ipaddress
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .validate import is_hostname, is_ip, why_unsendable


# ---------------- agent ----------------
class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._-]+$")


class RegisterOut(BaseModel):
    node_id: int
    token: str
    status: str


class PortIn(BaseModel):
    private: int
    public: int | None = None
    protocol: str = "tcp"


class ContainerIn(BaseModel):
    id: str = ""
    name: str
    image: str = ""
    state: str = ""
    labels: dict[str, str] = {}
    ports: list[PortIn] = []
    networks: dict[str, str] = {}


_MAX_REPORT_DEPTH = 8  # laporan agent yang asli paling dalam 5 tingkat


def _storable(v: Any, depth: int = _MAX_REPORT_DEPTH) -> Any:
    """Buang isi yang bisa disimpan tetapi tidak bisa dibaca atau dikirim lagi.

    Surrogate tanpa pasangan (mis. \\ud800) menjadi '?', dan data yang terlalu dalam menjadi None.
    """
    if isinstance(v, str):
        return v.encode("utf-8", "replace").decode("utf-8")
    if not isinstance(v, (dict, list)):
        return v
    if depth == 0:
        return None
    if isinstance(v, dict):
        return {_storable(k): _storable(x, depth - 1) for k, x in v.items()}
    return [_storable(x, depth - 1) for x in v]


class ReportIn(BaseModel):
    agent_version: str = ""
    internal_ip: str = ""
    public_ip: str = ""
    docker_network: str = ""
    applied_hash: str | None = None
    host: dict[str, Any] = {}
    containers: list[ContainerIn] = []

    @model_validator(mode="before")
    @classmethod
    def _only_storable(cls, data: Any) -> Any:
        return _storable(data)

    @field_validator("internal_ip", "public_ip")
    @classmethod
    def _ip_or_empty(cls, v: str) -> str:
        """IP yang salah diabaikan (server memakai yang terakhir), supaya sisa laporannya tetap diterima."""
        return v.strip() if is_ip(v.strip()) else ""


class ReportOut(BaseModel):
    status: str
    config_hash: str
    traefik: dict[str, str] = Field(default_factory=dict,
                                    description="Update Traefik yang diminta admin: image, request")
    tunnel: dict[str, str] | None = Field(None, description="Token cloudflared; kosong = cp-cloudflared dihapus")


class ConfigOut(BaseModel):
    hash: str
    config: dict[str, Any]


# ---------------- admin ----------------
class NodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    status: str
    internal_ip: str
    public_ip: str
    internal_ip_override: str
    public_ip_override: str
    docker_network: str
    agent_version: str
    host_info: dict[str, Any]
    config_hash: str
    config_applied_hash: str
    tunnel_enabled: bool
    tunnel_name: str
    last_seen: datetime | None
    claim: str = Field(description="Terisi bila ada agent lain yang meminta memakai nama node ini")
    claim_from: str


class NodePatch(BaseModel):
    status: str | None = Field(None, pattern="^(approved|pending|disabled)$")
    internal_ip_override: str | None = None
    public_ip_override: str | None = None

    @field_validator("internal_ip_override", "public_ip_override")
    @classmethod
    def _valid_ip(cls, v: str | None) -> str | None:
        v = (v or "").strip()
        if v and not is_ip(v):
            raise ValueError(f"{v!r} bukan alamat IP yang benar")
        return v


class ClaimIn(BaseModel):
    claim: str = Field(description="Nilai 'claim' dari data node")
    approve: bool


class ContainerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    node_id: int
    name: str
    image: str
    state: str
    labels: dict[str, str]
    ports: list[dict[str, Any]]
    networks: dict[str, str]
    last_seen: datetime


class RouteBase(BaseModel):
    rule: str | None = None
    hostnames: list[str] | None = Field(None, description="Alternatif rule: dibuat menjadi Host(`a`) || Host(`b`)")
    entrypoints: list[str] | None = None
    middlewares: list[str] | None = None
    priority: int | None = None
    tls: bool | None = None
    cert_resolver: str | None = None
    target_url: str | None = None
    container_name: str | None = None
    container_port: int | None = None
    scheme: str | None = Field(None, pattern="^(http|https|h2c)$")
    pass_host_header: bool | None = None
    skip_tls_verify: bool | None = Field(None, description="Jangan periksa sertifikat tujuan https (mis. Proxmox)")
    access_list_id: int | None = Field(None, description="ID daftar akses (GET /api/access-lists). null = terbuka untuk semua")
    dns_internal: bool | None = None
    dns_public: bool | None = Field(None, description="Cloudflare menuju IP publik node")
    dns_private: bool | None = Field(None, description="Cloudflare menuju IP internal node, tanpa proxy")
    dns_tunnel: bool | None = Field(None, description="Cloudflare lewat tunnel node (aktifkan dulu di halaman node)")
    private_restrict: bool | None = Field(None, description="Route dns_private hanya menerima IP di CP_PRIVATE_RANGES")
    dns_proxied: bool | None = None
    dns_ip: str | None = Field(None, description="Route tanpa tujuan (DNS saja): IP server lain untuk DNS. Kosong = IP node")
    enabled: bool | None = None

    @field_validator("dns_ip")
    @classmethod
    def _valid_dns_ip(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None if v is None else ""
        try:
            return str(ipaddress.IPv4Address(v.strip()))
        except ValueError:
            raise ValueError("IP DNS harus IPv4") from None

    @field_validator("hostnames")
    @classmethod
    def _valid_hostnames(cls, v: list[str] | None) -> list[str] | None:
        hosts = [h.strip().lower() for h in v or [] if h.strip()]
        if bad := next((h for h in hosts if not is_hostname(h)), None):
            raise ValueError(f"{bad!r} bukan hostname yang benar")
        return hosts or None

    @model_validator(mode="after")
    def _sendable(self):
        if why := why_unsendable(self.model_dump()):
            raise ValueError(f"isian {why}")
        return self

    @model_validator(mode="after")
    def _one_cloudflare_target(self):
        if sum(bool(x) for x in (self.dns_public, self.dns_private, self.dns_tunnel)) > 1:
            raise ValueError("pilih salah satu: dns_public, dns_private, atau dns_tunnel")
        return self


class RouteCreate(RouteBase):
    node_id: int
    name: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_-]+$")

    @model_validator(mode="after")
    def _need_rule_and_target(self):
        if not (self.rule or self.hostnames):
            raise ValueError("isi 'rule' atau 'hostnames'")
        return self


class RoutePatch(RouteBase):
    pass


class RouteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    node_id: int
    name: str
    source: str
    overridden: bool
    enabled: bool
    rule: str
    entrypoints: list[str]
    middlewares: list[str]
    priority: int | None
    tls: bool
    cert_resolver: str
    target_url: str
    container_name: str
    container_port: int | None
    scheme: str
    pass_host_header: bool
    skip_tls_verify: bool
    access_list_id: int | None
    dns_internal: bool
    dns_public: bool
    dns_private: bool
    dns_tunnel: bool
    private_restrict: bool
    dns_proxied: bool | None
    dns_ip: str
    updated_at: datetime


class AccessListOut(BaseModel):
    """Hash password sengaja tidak dikembalikan."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    satisfy_any: bool = Field(description="True: cukup IP diizinkan ATAU login benar. False: keduanya")
    pass_auth: bool = Field(description="Header Authorization diteruskan ke aplikasi")
    usernames: list[str]
    allow: list[str] = Field(description="IP/subnet yang diizinkan, selain itu ditolak")


class MiddlewareIn(BaseModel):
    config: dict[str, Any]

    @field_validator("config")
    @classmethod
    def _sendable(cls, v: dict[str, Any]) -> dict[str, Any]:
        if why := why_unsendable(v):
            raise ValueError(f"config {why}")
        return v


class MiddlewareOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    config: dict[str, Any]


class CertificateIn(BaseModel):
    cert: str = Field("", description="PEM sertifikat domain. Kosongkan cert, key, dan chain bila hanya mengubah nodes")
    key: str = Field("", description="PEM private key tanpa password", repr=False)
    chain: str = Field("", description="PEM CA bundle / intermediate")
    nodes: list[int] | None = Field(None, description="ID node yang boleh menerima sertifikat ini")


class CertificateOut(BaseModel):
    """Private key sengaja tidak pernah dikembalikan."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    domains: list[str]
    issuer: str
    fingerprint: str
    chain_complete: bool
    not_before: datetime
    not_after: datetime
    node_names: list[str]


class DnsRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    name: str
    type: str
    content: str
    proxied: bool
    updated_at: datetime


class HostnameConflictOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    name: str
    node_id: int
    node_name: str
    owner_name: str


class HostnameMoveIn(BaseModel):
    provider: str
    name: str
    node_id: int


class SyncOut(BaseModel):
    dry_run: bool
    actions: list[str]
    errors: list[str]
