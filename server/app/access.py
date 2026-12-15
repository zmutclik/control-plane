"""Daftar akses route: IP yang diizinkan (sisanya ditolak) dan/atau login basic auth.

Di Traefik:
  - IP      -> middleware ipAllowList
  - login   -> middleware basicAuth (removeHeader bila login tidak diteruskan ke aplikasi)
  - "cukup salah satu" dengan IP dan login sekaligus -> dua router untuk route yang sama:
      router dengan ClientIP(...) tanpa login (rule lebih panjang, jadi dicocokkan lebih dulu),
      dan router dengan login untuk pengunjung lainnya.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from .inventory import audit, refresh_node_config
from .models import AccessList

USERNAME = re.compile(r"[A-Za-z0-9._@-]{1,64}")
NAME = re.compile(r"[A-Za-z0-9 ._-]{1,100}")
_MAX_ENTRIES = 200
_APR1_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


class AccessError(ValueError):
    """Pesan ditampilkan ke pengguna."""


def apr1(password: str, salt: str | None = None) -> str:
    """Hash htpasswd "$apr1$" (MD5 Apache), sama dengan `htpasswd -m` atau `openssl passwd -apr1`.

    Traefik memeriksa hash ini di setiap request. Bcrypt jauh lebih lambat untuk itu, sehingga setiap file
    statis halaman ikut tertunda; karena itu dipilih apr1, seperti bawaan htpasswd.
    """
    salt = (salt or "".join(secrets.choice(_APR1_ALPHABET) for _ in range(8)))[:8]
    pw, magic = password.encode(), b"$apr1$"
    s = salt.encode()
    final = hashlib.md5(pw + s + pw).digest()
    ctx = pw + magic + s
    for i in range(len(pw), 0, -16):
        ctx += final[:min(16, i)]
    i = len(pw)
    while i:
        ctx += b"\0" if i & 1 else pw[:1]
        i >>= 1
    final = hashlib.md5(ctx).digest()
    for i in range(1000):
        c = (pw if i & 1 else final) + (s if i % 3 else b"") + (pw if i % 7 else b"") + (final if i & 1 else pw)
        final = hashlib.md5(c).digest()

    def b64(v: int, n: int) -> str:
        out = ""
        for _ in range(n):
            out += _APR1_ALPHABET[v & 0x3F]
            v >>= 6
        return out

    f = final
    text = "".join(b64((f[a] << 16) | (f[b] << 8) | f[c], 4)
                   for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)))
    return f"$apr1${salt}${text}{b64(f[11], 2)}"


def normalize_ip(v: str) -> str:
    """IP atau subnet dalam bentuk baku. 10.0.0.5/8 menjadi 10.0.0.0/8."""
    v = v.strip()
    try:
        return str(ipaddress.ip_network(v, strict=False)) if "/" in v else str(ipaddress.ip_address(v))
    except ValueError:
        raise AccessError(f"{v!r} bukan IP atau subnet yang benar, contoh 192.168.1.10 atau 10.0.0.0/8.") from None


@dataclass
class UserRow:
    username: str
    password: str = ""
    original: str = ""  # nama sebelum diedit; kosong untuk pengguna baru


@dataclass
class AccessInput:
    name: str
    satisfy_any: bool = False
    pass_auth: bool = False
    users: list[UserRow] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)


def _users(row: AccessList, rows: list[UserRow]) -> list[dict[str, str]]:
    old = {u["username"]: u["hash"] for u in row.users or []}
    out: list[dict[str, str]] = []
    for u in rows:
        name = u.username.strip()
        if not name and not u.password:
            continue  # baris kosong
        if not USERNAME.fullmatch(name):
            raise AccessError(f"Nama pengguna {name!r} hanya boleh huruf, angka, titik, strip, garis bawah, atau @.")
        if any(x["username"] == name for x in out):
            raise AccessError(f"Nama pengguna {name!r} dipakai dua kali.")
        if u.password:
            out.append({"username": name, "hash": apr1(u.password)})
        elif u.original in old:
            out.append({"username": name, "hash": old[u.original]})
        else:
            raise AccessError(f"Isi password untuk {name}.")
    return out


def save_access_list(db: Session, row: AccessList, data: AccessInput, actor: str) -> AccessList:
    name = data.name.strip()
    if not NAME.fullmatch(name):
        raise AccessError("Nama hanya boleh huruf, angka, spasi, titik, strip, atau garis bawah.")
    if db.scalar(select(AccessList.id).where(AccessList.name == name, AccessList.id != (row.id or 0))):
        raise AccessError(f"Nama '{name}' sudah dipakai.")
    allow = list(dict.fromkeys(normalize_ip(v) for v in data.allow if v.strip()))
    users = _users(row, data.users)
    if not allow and not users:
        raise AccessError("Isi paling sedikit satu IP yang diizinkan atau satu pengguna.")
    if len(allow) > _MAX_ENTRIES or len(users) > _MAX_ENTRIES:
        raise AccessError(f"Paling banyak {_MAX_ENTRIES} IP dan {_MAX_ENTRIES} pengguna.")
    row.name, row.satisfy_any, row.pass_auth, row.users, row.allow = name, data.satisfy_any, data.pass_auth, users, allow
    db.add(row)
    db.flush()
    audit(db, actor, "access.save", f"{row.name} ip={','.join(allow) or '-'} pengguna={','.join(u['username'] for u in users) or '-'} "
          f"{'cukup salah satu' if row.satisfy_any else 'semua syarat'}{', login diteruskan' if row.pass_auth else ''}")
    _refresh_users_of(db, row, actor)
    db.commit()
    return row


def delete_access_list(db: Session, row: AccessList, actor: str) -> None:
    if row.routes:
        names = ", ".join(f"{r.node.name}/{r.name}" for r in row.routes[:5])
        more = f" dan {len(row.routes) - 5} lainnya" if len(row.routes) > 5 else ""
        raise AccessError(f"Masih dipakai route {names}{more}. Ganti daftar akses di route itu dulu.")
    audit(db, actor, "access.delete", row.name)
    db.delete(row)
    db.commit()


def _refresh_users_of(db: Session, row: AccessList, actor: str) -> None:
    for node in {r.node_id: r.node for r in row.routes}.values():
        refresh_node_config(db, node, actor)


def access_lists(db: Session) -> list[AccessList]:
    return list(db.scalars(select(AccessList).order_by(AccessList.name)))
