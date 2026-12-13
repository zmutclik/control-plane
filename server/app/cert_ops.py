"""Operasi sertifikat yang dipakai bersama oleh Admin API dan Web UI."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .certs import CertError, encrypt_key, parse_certificate
from .inventory import audit, refresh_all_nodes
from .models import AcmeOrder, Certificate, Node


def _set_nodes(db: Session, row: Certificate, node_ids: list[int]) -> None:
    nodes = list(db.scalars(select(Node).where(Node.id.in_(node_ids)))) if node_ids else []
    if len(nodes) != len(set(node_ids)):
        raise CertError("Ada node yang tidak ditemukan.")
    row.nodes = nodes


def save_certificate(
    db: Session, row: Certificate, actor: str, *, cert: bytes = b"", key: bytes = b"", chain: bytes = b"",
    node_ids: list[int] | None = None,
) -> Certificate:
    """Simpan sertifikat baru, perpanjangan, atau hanya daftar node (bila file tidak dikirim)."""
    if cert.strip() or key.strip() or chain.strip() or row.id is None:
        if actor != "letsencrypt" and acme_order(db, row):
            raise CertError("Sertifikat ini diperpanjang otomatis oleh Let's Encrypt, jadi filenya tidak bisa diganti.")
        p = parse_certificate(cert, key, chain)
        row.cert_pem, row.key_pem = p.cert_pem, encrypt_key(p.key_pem)
        row.domains, row.issuer, row.fingerprint = p.domains, p.issuer, p.fingerprint
        row.not_before, row.not_after, row.chain_complete = p.not_before, p.not_after, p.chain_complete
    if node_ids is not None:
        _set_nodes(db, row, node_ids)
    db.add(row)
    db.flush()
    audit(db, actor, "certificate.save", f"{row.name} domain={','.join(row.domains)} "
          f"berlaku sampai {row.not_after:%Y-%m-%d} node={','.join(n.name for n in row.nodes) or '-'}")
    refresh_all_nodes(db, actor)
    db.commit()
    return row


def acme_order(db: Session, cert: Certificate) -> AcmeOrder | None:
    return db.scalar(select(AcmeOrder).where(AcmeOrder.certificate_id == cert.id)) if cert.id else None


def delete_certificate(db: Session, row: Certificate, actor: str) -> None:
    if order := acme_order(db, row):
        db.delete(order)  # tanpa ini sertifikat akan diminta lagi
        db.flush()
    audit(db, actor, "certificate.delete", f"{row.name} domain={','.join(row.domains)}")
    db.delete(row)
    db.flush()
    refresh_all_nodes(db, actor)
    db.commit()
