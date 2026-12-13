"""Pemeriksaan nilai yang berasal dari agent, label container, atau isian pengguna."""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

_HOSTNAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")


def is_hostname(v: str) -> bool:
    return len(v) <= 253 and _HOSTNAME.fullmatch(v) is not None


def is_ip(v: str) -> bool:
    if "%" in v:  # zona IPv6 boleh berisi teks apa pun, termasuk spasi
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def has_template(v: Any) -> bool:
    """Traefik menjalankan {{ ... }} di file config sebagai template, jadi nilai seperti itu tidak boleh dikirim."""
    return "{{" in json.dumps(v, ensure_ascii=False)
