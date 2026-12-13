from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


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


class ReportIn(BaseModel):
    agent_version: str = ""
    internal_ip: str = ""
    public_ip: str = ""
    docker_network: str = ""
    applied_hash: str | None = None
    host: dict[str, Any] = {}
    containers: list[ContainerIn] = []


class ReportOut(BaseModel):
    status: str
    config_hash: str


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
    last_seen: datetime | None


class NodePatch(BaseModel):
    status: str | None = Field(None, pattern="^(approved|pending|disabled)$")
    internal_ip_override: str | None = None
    public_ip_override: str | None = None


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
    dns_internal: bool | None = None
    dns_public: bool | None = Field(None, description="Cloudflare menuju IP publik node")
    dns_private: bool | None = Field(None, description="Cloudflare menuju IP internal node, tanpa proxy")
    private_restrict: bool | None = Field(None, description="Route dns_private hanya menerima IP di CP_PRIVATE_RANGES")
    dns_proxied: bool | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def _one_cloudflare_target(self):
        if self.dns_public and self.dns_private:
            raise ValueError("pilih salah satu: dns_public atau dns_private")
        return self


class RouteCreate(RouteBase):
    node_id: int
    name: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_-]+$")

    @model_validator(mode="after")
    def _need_rule_and_target(self):
        if not (self.rule or self.hostnames):
            raise ValueError("isi 'rule' atau 'hostnames'")
        if not (self.target_url or self.container_name):
            raise ValueError("isi 'target_url' atau 'container_name'")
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
    dns_internal: bool
    dns_public: bool
    dns_private: bool
    private_restrict: bool
    dns_proxied: bool | None
    updated_at: datetime


class MiddlewareIn(BaseModel):
    config: dict[str, Any]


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


class SyncOut(BaseModel):
    dry_run: bool
    actions: list[str]
    errors: list[str]
