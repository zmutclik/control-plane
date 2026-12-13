from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class DesiredRecord:
    name: str
    content: str            # IP tujuan
    type: str = "A"
    proxied: bool = False   # hanya dipakai Cloudflare


@dataclass
class ProviderRecord:
    name: str
    content: str
    type: str = "A"
    proxied: bool = False
    external_id: str = ""


class DnsProvider(Protocol):
    """Interface yang wajib dipenuhi setiap provider DNS (Cloudflare, Pi-hole, ...)."""

    name: str

    def supports(self, hostname: str) -> bool:
        """Apakah provider ini boleh mengelola hostname tsb (mis. zone Cloudflare cocok)."""

    def get(self, hostname: str, rtype: str) -> list[ProviderRecord]:
        """Record yang ada sekarang di provider untuk hostname tsb."""

    def create(self, rec: DesiredRecord) -> str:
        """Buat record, return external_id."""

    def update(self, existing: ProviderRecord, rec: DesiredRecord) -> str:
        """Ubah record, return external_id."""

    def delete(self, existing: ProviderRecord) -> None: ...

    def close(self) -> None: ...
