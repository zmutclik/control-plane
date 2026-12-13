"""Sertifikat TLS milik sendiri (mis. wildcard Sectigo): validasi, pencocokan, enkripsi private key."""
from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7

from .config import get_settings

if TYPE_CHECKING:
    from .models import Certificate

_ENC = "enc:v1:"
_PUB = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


class CertError(ValueError):
    """Pesan ditampilkan ke admin, jadi tidak boleh memuat isi private key."""


@dataclass
class ParsedCert:
    cert_pem: str           # sertifikat domain + intermediate, urutan sudah benar
    key_pem: str
    domains: list[str]
    issuer: str
    fingerprint: str
    not_before: datetime
    not_after: datetime
    chain_complete: bool


# ---------- enkripsi private key di database ----------
def _fernet() -> Fernet | None:
    secret = get_settings().secret_key
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest())) if secret else None


def encrypt_key(pem: str) -> str:
    f = _fernet()
    return _ENC + f.encrypt(pem.encode()).decode() if f else pem


def decrypt_key(stored: str) -> str:
    if not stored.startswith(_ENC):
        return stored
    f = _fernet()
    if f is None:
        raise CertError("private key terenkripsi, tetapi CP_SECRET_KEY tidak di-set")
    try:
        return f.decrypt(stored[len(_ENC):].encode()).decode()
    except InvalidToken:
        raise CertError("CP_SECRET_KEY berbeda dari yang dipakai saat sertifikat disimpan") from None


# ---------- validasi ----------
def _load_certs(data: bytes, label: str) -> list[x509.Certificate]:
    data = data.strip()
    if not data:
        return []
    try:
        if b"BEGIN PKCS7" in data:
            return list(pkcs7.load_pem_pkcs7_certificates(data))
        blocks = _CERT_RE.findall(data)
        if blocks:
            return [x509.load_pem_x509_certificate(b) for b in blocks]
        return [x509.load_der_x509_certificate(data)]
    except Exception:
        raise CertError(f"{label} tidak bisa dibaca. Pakai file .crt, .cer, .pem, atau .ca-bundle.") from None


def _load_key(data: bytes):
    try:
        return serialization.load_pem_private_key(data.strip(), password=None)
    except TypeError:
        raise CertError("Private key masih dikunci password. Buka dulu dengan: "
                        "openssl pkey -in terkunci.key -out terbuka.key") from None
    except Exception:
        raise CertError("Private key tidak bisa dibaca. Pakai file .key yang dibuat bersama CSR.") from None


def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:
        return False


def parse_certificate(cert: bytes, key: bytes, chain: bytes = b"") -> ParsedCert:
    certs = _load_certs(cert, "Sertifikat") + _load_certs(chain, "CA bundle")
    if not certs:
        raise CertError("Sertifikat belum diisi.")
    private = _load_key(key)
    public = private.public_key().public_bytes(*_PUB)
    leaf = next((c for c in certs if c.public_key().public_bytes(*_PUB) == public), None)
    if leaf is None:
        raise CertError("Private key tidak cocok dengan sertifikat. Pakai key yang dibuat bersama CSR pembelian ini.")

    now = datetime.now(UTC)
    if leaf.not_valid_after_utc <= now:
        raise CertError(f"Sertifikat sudah kedaluwarsa sejak {leaf.not_valid_after_utc:%Y-%m-%d}.")
    if leaf.not_valid_before_utc > now:
        raise CertError(f"Sertifikat baru berlaku mulai {leaf.not_valid_before_utc:%Y-%m-%d}.")
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        domains = [d.lower() for d in san.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        domains = []
    if not domains:
        raise CertError("Sertifikat tidak memuat nama domain (SAN), jadi akan ditolak browser.")

    # Susun rantai domain -> intermediate. Root tidak dikirim karena sudah ada di perangkat pengguna.
    ordered, current = [leaf], leaf
    while current.issuer != current.subject:
        parent = next((c for c in certs if c not in ordered and _issued_by(current, c)), None)
        if parent is None or parent.issuer == parent.subject:
            break
        ordered.append(parent)
        current = parent

    org = (leaf.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
           or leaf.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME))
    return ParsedCert(
        cert_pem="".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in ordered),
        key_pem=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()).decode(),
        domains=list(dict.fromkeys(domains)),
        issuer=str(org[0].value) if org else "",
        fingerprint=leaf.fingerprint(hashes.SHA256()).hex(),
        not_before=leaf.not_valid_before_utc.replace(tzinfo=None),
        not_after=leaf.not_valid_after_utc.replace(tzinfo=None),
        chain_complete=len(ordered) > 1 or leaf.issuer == leaf.subject,
    )


# ---------- pencocokan ----------
def covers(domains: Iterable[str], host: str) -> bool:
    """Wildcard hanya berlaku satu tingkat: *.rs.id cocok a.rs.id, tidak cocok rs.id atau a.b.rs.id."""
    host = host.lower()
    _, _, parent = host.partition(".")
    return any(d == host or (d.startswith("*.") and parent and d[2:] == parent) for d in domains)


def best_certificate(certs: Iterable[Certificate], host: str) -> Certificate | None:
    """Sertifikat yang cocok; bila ada beberapa, yang masa berlakunya paling lama."""
    return max((c for c in certs if covers(c.domains, host)), key=lambda c: (c.not_after, c.id), default=None)
