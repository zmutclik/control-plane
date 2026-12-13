"""Meminta sertifikat dari Let's Encrypt (protokol ACME) lewat challenge DNS-01.

DNS-01 membuktikan kepemilikan domain dengan record TXT sementara, jadi server ini tidak perlu
bisa diakses dari internet dan sertifikat wildcard bisa diminta.
"""
from __future__ import annotations

import datetime as dt
import logging
import time
from collections.abc import Callable
from typing import Protocol

import josepy as jose
from acme import challenges, client, crypto_util, errors, messages
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

log = logging.getLogger(__name__)
_PEM = (serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class AcmeError(RuntimeError):
    """Pesan ditampilkan ke admin."""


class TxtProvider(Protocol):
    def create_txt(self, name: str, value: str) -> str: ...

    def delete_txt(self, name: str, record_id: str) -> None: ...


def new_account_key() -> str:
    return rsa.generate_private_key(65537, 2048).private_bytes(*_PEM).decode()


def _explain(e: Exception) -> str:
    if isinstance(e, errors.ValidationError):
        parts = []
        for authz in e.failed_authzrs:
            for ch in authz.body.challenges:
                if ch.error is not None:
                    parts.append(f"{authz.body.identifier.value}: {ch.error.detail}")
        return "Verifikasi domain ditolak. " + "; ".join(parts)
    if isinstance(e, errors.TimeoutError):
        return "Let's Encrypt tidak selesai memproses dalam batas waktu."
    if isinstance(e, messages.Error):
        return f"Let's Encrypt menolak permintaan: {e.detail or e.typ}"
    return str(e) or type(e).__name__


def obtain(
    domains: list[str], dns: TxtProvider, *, directory: str, account_key: str, account: str = "", email: str = "",
    save_account: Callable[[str], None] = lambda _: None, dns_wait: float = 20, timeout: int = 180,
    verify_tls: bool = True,
) -> tuple[str, str]:
    """Return (fullchain_pem, private_key_pem). Record TXT selalu dibersihkan, juga saat gagal."""
    created: list[tuple[str, str]] = []
    try:
        key = jose.JWKRSA(key=serialization.load_pem_private_key(account_key.encode(), None))
        net = client.ClientNetwork(key, user_agent="control-plane", verify_ssl=verify_tls)
        acme = client.ClientV2(client.ClientV2.get_directory(directory, net), net=net)
        if account:
            net.account = messages.RegistrationResource.json_loads(account)
        else:
            reg = acme.new_account(messages.NewRegistration.from_data(
                email=email or None, terms_of_service_agreed=True))
            save_account(reg.json_dumps())

        cert_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(*_PEM)
        order = acme.new_order(crypto_util.make_csr(cert_key, domains))

        todo = []
        for authz in order.authorizations:
            if authz.body.status == messages.STATUS_VALID:
                continue  # masih terverifikasi dari permintaan sebelumnya
            ch = next((c for c in authz.body.challenges if isinstance(c.chall, challenges.DNS01)), None)
            if ch is None:
                raise AcmeError(f"{authz.body.identifier.value}: verifikasi DNS tidak ditawarkan.")
            response, value = ch.response_and_validation(key)
            name = ch.chall.validation_domain_name(authz.body.identifier.value)
            created.append((name, dns.create_txt(name, value)))
            todo.append((ch, response))
        if todo:
            time.sleep(dns_wait)  # beri waktu record TXT tersebar ke semua nameserver
        for ch, response in todo:
            acme.answer_challenge(ch, response)
        done = acme.poll_and_finalize(order, dt.datetime.now() + dt.timedelta(seconds=timeout))
        return done.fullchain_pem, cert_key.decode()
    except AcmeError:
        raise
    except Exception as e:
        raise AcmeError(_explain(e)) from e
    finally:
        for name, rid in created:
            try:
                dns.delete_txt(name, rid)
            except Exception as e:
                log.warning("record TXT %s tidak terhapus: %s", name, e)
