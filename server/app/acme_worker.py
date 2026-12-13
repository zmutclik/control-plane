"""Permintaan dan perpanjangan sertifikat Let's Encrypt di background."""
from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import app_settings
from .acme_client import AcmeError, new_account_key, obtain
from .cert_ops import save_certificate
from .certs import CertError
from .config import get_settings
from .dns import cloudflare
from .dns.cloudflare import CloudflareProvider
from .inventory import audit
from .models import AcmeOrder, Certificate, Node, utcnow

log = logging.getLogger(__name__)
_trigger = threading.Event()
_DOMAIN = re.compile(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


def create_order(db: Session, domains: list[str], node_ids: list[int], actor: str) -> AcmeOrder:
    domains = list(dict.fromkeys(d.strip().lower().rstrip(".") for d in domains if d.strip()))
    if not domains:
        raise CertError("Domain belum diisi.")
    for d in domains:
        if not _DOMAIN.fullmatch(d):
            raise CertError(f"'{d}' bukan nama domain yang benar. Contoh: *.rsud.id")
    if not (token := get_settings().cloudflare_api_token):
        raise CertError("Token Cloudflare belum diatur.")
    try:
        zones = cloudflare.token_zones(token)
    except Exception as e:
        raise CertError(f"Cloudflare menolak token di server atau tidak bisa dihubungi. {str(e)[:200]}") from None
    if not zones:
        raise CertError("Token Cloudflare tidak punya akses ke domain mana pun.")
    for d in domains:
        if not any(d == z or d.endswith("." + z) for z in zones):
            raise CertError(f"Token Cloudflare tidak bisa mengelola '{d}'. Domain yang bisa: {', '.join(zones)}.")
    if any(sorted(o.domains) == sorted(domains) for o in db.scalars(select(AcmeOrder))):
        raise CertError("Sertifikat untuk domain ini sudah ada di daftar.")
    order = AcmeOrder(domains=domains, status="pending", failures=0, next_attempt=utcnow())
    order.nodes = list(db.scalars(select(Node).where(Node.id.in_(node_ids)))) if node_ids else []
    db.add(order)
    audit(db, actor, "certificate.request", f"domain={','.join(domains)}")
    db.commit()
    _trigger.set()
    return order


def retry_now(db: Session, order: AcmeOrder) -> None:
    order.status, order.next_attempt = "pending", utcnow()
    db.commit()
    _trigger.set()


def _renew_at(c: Certificate):
    # sepertiga masa berlaku terakhir: 30 hari untuk sertifikat 90 hari, dan tetap benar bila dipersingkat
    # jeda minimum mencegah permintaan beruntun yang menghabiskan kuota Let's Encrypt
    return max(c.not_after - (c.not_after - c.not_before) / 3, utcnow() + timedelta(hours=12))


def _free_name(db: Session, domain: str) -> str:
    base = domain.replace("*.", "wildcard.")[:90]
    used, name, i = set(db.scalars(select(Certificate.name))), base, 2
    while name in used:
        name, i = f"{base}-{i}", i + 1
    return name


def process(session_factory: Callable[[], Session], order_id: int, obtain_fn=obtain) -> None:
    """Satu percobaan. Sesi DB tidak ditahan selama menunggu jaringan."""
    s = get_settings()
    acc_key, acc_reg = f"acme_key:{s.acme_directory}", f"acme_account:{s.acme_directory}"
    with session_factory() as db:
        order = db.get(AcmeOrder, order_id)
        if order is None:
            return
        domains, token = list(order.domains), s.cloudflare_api_token
        key = app_settings.get(db, acc_key)
        if not key:
            key = new_account_key()
            app_settings.put(db, acc_key, key, secret=True)
        account, email = app_settings.get(db, acc_reg), app_settings.get(db, app_settings.ACME_EMAIL)
        order.status = "running"
        db.commit()

    def save_account(value: str) -> None:
        with session_factory() as db:
            app_settings.put(db, acc_reg, value)
            db.commit()

    error, result = "", None
    try:
        if not token:
            raise AcmeError("Token Cloudflare belum diatur.")
        dns = CloudflareProvider(token)
        try:
            result = obtain_fn(domains, dns, directory=s.acme_directory, account_key=key, account=account,
                               email=email, save_account=save_account, dns_wait=s.acme_dns_wait)
        finally:
            dns.close()
    except Exception as e:
        error = str(e) if isinstance(e, AcmeError) else f"Kesalahan tak terduga: {type(e).__name__}"
        log.warning("sertifikat %s gagal: %s", ",".join(domains), e)

    with session_factory() as db:
        order = db.get(AcmeOrder, order_id)
        if order is None:  # dihapus admin selama proses berjalan
            return
        if result:
            try:
                cert = order.certificate or Certificate(name=_free_name(db, domains[0]))
                # saat perpanjangan, daftar node mengikuti yang terakhir diatur admin
                nodes = None if order.certificate else [n.id for n in order.nodes]
                save_certificate(db, cert, "letsencrypt", cert=result[0].encode(), key=result[1].encode(),
                                 node_ids=nodes)
                order.certificate, order.status, order.last_error, order.failures = cert, "issued", "", 0
                order.next_attempt = _renew_at(cert)
            except CertError as e:
                db.rollback()
                error = str(e)
        if error:
            # Let's Encrypt membatasi kegagalan per jam, jadi jeda makin panjang: 1, 2, 4, ... maksimal 24 jam
            order.failures += 1
            order.status, order.last_error = "error", error[:1000]
            order.next_attempt = utcnow() + timedelta(hours=min(2 ** (order.failures - 1), 24))
            audit(db, "letsencrypt", "certificate.failed", f"domain={','.join(domains)}: {error}")
        db.commit()


class AcmeWorker(threading.Thread):
    def __init__(self, session_factory: Callable[[], Session], interval: int = 60):
        super().__init__(daemon=True, name="acme")
        self.session_factory, self.interval = session_factory, interval
        self._halt = threading.Event()

    def run(self) -> None:
        while not self._halt.is_set():
            try:
                with self.session_factory() as db:
                    due = list(db.scalars(select(AcmeOrder.id).where(AcmeOrder.next_attempt <= utcnow())))
                for oid in due:
                    if self._halt.is_set():
                        return
                    process(self.session_factory, oid)
            except Exception:
                log.exception("worker sertifikat gagal")
            _trigger.wait(timeout=self.interval)
            _trigger.clear()

    def stop(self) -> None:
        self._halt.set()
        _trigger.set()
