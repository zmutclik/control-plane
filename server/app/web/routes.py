"""Web UI sederhana (Jinja2, tanpa build frontend)."""
import re
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import app_settings
from ..access import AccessError, AccessInput, UserRow, access_lists, delete_access_list, save_access_list
from ..acme_worker import create_order, retry_now
from ..auth import require_admin, require_login
from ..backup import BackupError, restore_backup, restore_blocker
from ..cert_ops import acme_order, delete_certificate, save_certificate
from ..certs import CertError, best_certificate
from ..config import get_settings
from ..db import get_db
from ..dns import cloudflare
from ..dns.entries import EntryError, delete_entry, save_entry
from ..dns import sync as dns_sync
from ..dns import traffic as dns_traffic
from ..installer import public_url
from ..inventory import audit, node_config, refresh_node_config, resolve_claim
from ..labels import hosts_from_rule
from ..models import AccessList, AcmeOrder, AuditLog, Certificate, DnsEntry, DnsRecord, Node, Route, utcnow
from ..route_ops import create_route, delete_route, patch_route, reset_route
from ..schemas import NodePatch, RouteCreate, RoutePatch
from ..traefik import is_unsafe, redact_config, resolve_target
from .. import tunnel
from ..traefik_version import (baseline, choices, explain, node_problem, node_versions, parse, release_info,
                               request_update, running_version, suggested, traefik_container, update_state)
from ..validate import is_hostname, is_ip
from . import chart

# Operator boleh melihat semua halaman dan mengelola route; endpoint lain meminta require_admin
def _request_db(request: Request, db: Session = Depends(get_db)) -> None:
    """Sesi request ini dipakai juga oleh badge menu; membuka sesi kedua bisa menghabiskan pool."""
    request.state.db = db


router = APIRouter(dependencies=[Depends(require_login), Depends(_request_db)], include_in_schema=False)
templates = Jinja2Templates(
    directory=str(Path(__file__).parent / "templates"),
    context_processors=[lambda request: _base_context(request)],
)


def _base_context(request: Request) -> dict:
    user = getattr(request.state, "user", None)
    ctx = {"ok_message": _OK.get(request.query_params.get("ok", "")), "user": user, "badges": {}}
    if user and (db := getattr(request.state, "db", None)):
        ctx["badges"] = {"certs": cert_attention(db)}
    return ctx


def cert_issues(db: Session) -> list[dict]:
    """Sertifikat yang perlu perhatian, satu butir per sertifikat atau permintaan Let's Encrypt.

    kind problem: kedaluwarsa atau hampir (lihat _expiring), CA bundle belum ada, perpanjangan atau permintaan
    Let's Encrypt gagal. kind unsent: sertifikat yang cocok dengan route HTTPS di node yang belum dikirimi
    sertifikat apa pun untuk hostname itu.
    """
    certs = list(db.scalars(select(Certificate).order_by(Certificate.not_after)))
    orders = list(db.scalars(select(AcmeOrder).order_by(AcmeOrder.id)))
    auto = {o.certificate_id: o for o in orders if o.certificate_id}
    out = []

    def item(kind: str, level: str, title: str, text: str, url: str, action: str, key: str, subject: str) -> None:
        out.append({"kind": kind, "level": level, "area": "Sertifikat", "title": title, "text": text, "url": url,
                    "action": action, "when": None, "key": key, "subject": subject, "ok": "sudah beres"})

    # Yang dilihat jumlah gagalnya, karena status berganti ke "running" setiap kali dicoba lagi
    for o in orders:
        if o.certificate_id is None and (o.failures or o.status == "error"):
            item("problem", "bad", ", ".join(o.domains), f"gagal diminta ke Let's Encrypt: {o.last_error[:300]}",
                 "/ui/certificates", "Lihat", f"cert:{o.id}", f"order:{o.id}")
    for c in certs:
        d, order = days_left(c), auto.get(c.id)
        why, level = [], "warn"
        if order and (order.failures or order.status == "error"):
            why.append(f"perpanjangan otomatis gagal: {order.last_error[:300]}")
            level = "bad"
        if d < 0:
            why.append("sudah kedaluwarsa")
            level = "bad"
        elif d < (14 if order else 30):
            why.append(f"habis dalam {d} hari")
            level = "bad" if d < 7 else level
        if not c.chain_complete:
            why.append("CA bundle belum ada, sebagian HP akan menolak")
        if why:
            item("problem", level, c.name, "; ".join(why) + ".", f"/ui/certificates/{c.id}",
                 "Lihat" if order else "Perpanjang", f"certificate:{c.id}", f"certificate:{c.id}")
    if certs:
        unsent: dict[int, list[Route]] = {}
        for r in db.scalars(select(Route).where(Route.enabled, Route.tls).order_by(Route.name)):
            on_node = [c for c in certs if r.node in c.nodes]
            for h in hosts_from_rule(r.rule):
                if not best_certificate(on_node, h) and (c := best_certificate(certs, h)):
                    if r not in unsent.setdefault(c.id, []):
                        unsent[c.id].append(r)
        for c in certs:
            if rs := unsent.get(c.id):
                where = ", ".join(f"{r.name} di {r.node.name}" for r in rs[:5]) + (" dan lainnya" if len(rs) > 5 else "")
                item("unsent", "warn", c.name, f"Cocok untuk route {where}, tetapi belum dikirim ke node itu.",
                     f"/ui/certificates/{c.id}", "Atur node", f"certificate:{c.id}:unsent", f"certificate:{c.id}")
    return out


def cert_attention(db: Session) -> dict[str, int]:
    """Hitungan untuk badge menu Sertifikat, dari cert_issues."""
    issues = cert_issues(db)
    return {k: sum(1 for x in issues if x["kind"] == k) for k in ("problem", "unsent")}


def _online(node: Node) -> bool:
    if node.last_seen is None:
        return False
    return utcnow() - node.last_seen < timedelta(seconds=get_settings().node_offline_after)


def cloudflared_container(node: Node):
    return next((c for c in node.containers if c.name == "cp-cloudflared"), None)


def tunnel_problem(node: Node) -> str:
    """Masalah tunnel yang perlu ditindak, dari data di database saja (tanpa bertanya ke Cloudflare)."""
    if node.tunnel_error:
        return node.tunnel_error
    if not node.tunnel_enabled:
        return ""
    if not node.tunnel_on:
        return "Traefik atau agent belum mendukung tunnel. Jalankan ulang perintah pemasangan di VM ini."
    if not _online(node):
        return ""  # sudah dilaporkan sebagai node offline
    if err := (node.host_info or {}).get("tunnel_error"):
        return f"Agent gagal menjalankan cloudflared: {str(err)[:300]}"
    c = cloudflared_container(node)
    if c is None:
        return "Container cp-cloudflared belum ada di node."
    if c.state != "running":
        return f"Container cp-cloudflared tidak jalan ({c.state})."
    return ""


def route_state(r: Route) -> dict[str, str]:
    """Status route untuk ditampilkan, beserta alasan bila tidak melayani."""
    def state(level: str, label: str, help: str) -> dict[str, str]:
        return {"level": level, "label": label, "help": help}

    node = r.node
    if not r.enabled:
        return state("", "Nonaktif", "Route dimatikan di server.")
    if node.status != "approved":
        return state("warn", "Node belum aktif", "Route dikirim setelah node disetujui atau diaktifkan lagi.")
    if not r.has_target:
        return state("", "DNS saja", "Isi tujuan supaya hostname ini bisa dibuka lewat Traefik.")
    containers = {c.name: c for c in node.containers}
    url = resolve_target(r, node, containers)
    if not url:
        c = containers.get(r.container_name)
        if c is None:
            return state("bad", "Container tidak ada", f"Container {r.container_name} tidak ditemukan di node ini.")
        if c.state != "running":
            return state("bad", "Container tidak jalan", f"Route aktif lagi setelah container {c.name} dijalankan.")
        return state("bad", "Tujuan tidak terjangkau", "Container tidak punya IP atau port yang bisa dihubungi Traefik.")
    if is_unsafe(r, url):
        return state("bad", "Ditolak", "Route memuat '{{', yang dijalankan Traefik sebagai template.")
    if node.config_hash != node.config_applied_hash:
        return state("warn", "Menunggu agent", "Perubahan sudah disimpan, agent belum menerapkannya.")
    return state("ok", "Diterapkan", "Config route ini sudah ditulis agent untuk Traefik.")


def host_url(r: Route, host: str) -> str:
    """Alamat yang dibuka pengguna untuk hostname route ini. Kosong bila bukan hostname biasa."""
    if not is_hostname(host) or (r.source == "node" and not r.has_target):
        return ""
    # Route yang dibatasi ke satu path akan 404 di "/", jadi sertakan path-nya
    paths = re.findall(r"(?<![!A-Za-z])Path(?:Prefix)?\(\s*[`\"](/[^`\"]*)[`\"]\s*\)", r.rule)
    port = r.node.web_port(r.tls) if r.node else 0
    suffix = "" if port in (0, 443 if r.tls else 80) else f":{port}"
    return f"{'https' if r.tls else 'http'}://{host}{suffix}{quote(paths[0]) if len(paths) == 1 else ''}"


# Pesan sukses dipilih lewat kode, supaya isi URL tidak bisa menampilkan teks sembarang
_OK = {
    "node": "Pengaturan node disimpan.",
    "node-deleted": "Node dihapus.",
    "created": "Route dibuat. Agent menerapkannya dalam beberapa detik.",
    "saved": "Perubahan route disimpan. Agent menerapkannya dalam beberapa detik.",
    "deleted": "Route dihapus.",
    "disabled": "Route dinonaktifkan.",
    "reset": "Route kembali mengikuti label saat agent melapor berikutnya.",
    "cert": "Sertifikat disimpan dan dikirim ke node terpilih yang punya route cocok.",
    "requested": "Permintaan dikirim ke Let's Encrypt. Biasanya selesai dalam 1 sampai 2 menit.",
    "order-deleted": "Permintaan sertifikat dihapus.",
    "cert-deleted": "Sertifikat dihapus.",
    "restored": "Cadangan dipulihkan. Node kembali online setelah agent melapor, biasanya kurang dari 1 menit.",
    "dns": "Sync DNS selesai.",
    "dns-moved": "Hostname dipindahkan. DNS menyusul dalam beberapa detik.",
    "dns-entry": "DNS disimpan. Record dibuat dalam beberapa detik.",
    "dns-entry-deleted": "DNS dihapus.",
    "claim-approved": "Agent baru disetujui. Bila node ini memakai sertifikat, kirim lagi lewat menu Sertifikat.",
    "claim-rejected": "Permintaan ditolak. Agent lama tetap dipakai.",
    "traefik": "Permintaan update dikirim ke agent.",
    "traefik-cancel": "Permintaan update dibatalkan.",
    "access": "Daftar akses disimpan. Route yang memakainya diperbarui dalam beberapa detik.",
    "access-deleted": "Daftar akses dihapus.",
    "tunnel-on": "Tunnel aktif. Agent menjalankan cloudflared dalam beberapa detik.",
    "tunnel-off": "Tunnel dimatikan. Route lewat tunnel tidak bisa dibuka dari internet lagi.",
}


def _expiring(db: Session) -> list[Certificate]:
    """Sertifikat yang perlu perhatian. Yang dari Let's Encrypt hanya bila perpanjangannya terlambat."""
    auto = set(db.scalars(select(AcmeOrder.certificate_id).where(AcmeOrder.certificate_id.is_not(None))))
    return [c for c in db.scalars(select(Certificate).order_by(Certificate.not_after))
            if days_left(c) < (14 if c.id in auto else 30)]


def days_left(c: Certificate) -> int:
    return (c.not_after - utcnow()).days


_STATIC = Path(__file__).parent / "static"
templates.env.filters["route_state"] = route_state
templates.env.filters["angka"] = chart.angka
# Nama perubahan di Riwayat, dipakai juga ringkasan di Dashboard
AUDIT_NAMES = {
    "login.failed": "Login gagal", "node.register": "Node mendaftar", "node.reregister": "Node mendaftar ulang",
    "node.update": "Pengaturan node diubah", "traefik.update": "Update Traefik diminta",
    "traefik.target": "Target Traefik diganti", "traefik.cancel": "Update Traefik dibatalkan",
    "node.delete": "Node dihapus", "config.changed": "Config Traefik berubah",
    "route.create": "Route dibuat", "route.update": "Route diubah", "route.deleted": "Route dihapus",
    "route.disabled": "Route dinonaktifkan", "route.reset": "Route dikembalikan ke label",
    "middleware.put": "Middleware disimpan", "middleware.delete": "Middleware dihapus",
    "certificate.save": "Sertifikat disimpan", "certificate.request": "Sertifikat diminta",
    "certificate.failed": "Permintaan sertifikat gagal", "cloudflare.save": "Cloudflare diatur",
    "cloudflare.delete": "Token Cloudflare dihapus", "certificate.delete": "Sertifikat dihapus",
    "certificate.revoked": "Sertifikat ditarik dari node", "dns.sync": "Sync DNS", "backup.send": "Cadangan dikirim",
    "backup.restore": "Cadangan dipulihkan", "dns.move": "Hostname dipindah node",
    "node.claim.approve": "Agent pengganti disetujui", "node.claim.reject": "Agent pengganti ditolak",
    "access.save": "Daftar akses disimpan", "access.delete": "Daftar akses dihapus",
    "tunnel.create": "Tunnel dibuat", "tunnel.enable": "Tunnel diaktifkan", "tunnel.disable": "Tunnel dimatikan",
    "tunnel.delete": "Tunnel dihapus", "dns.entry.create": "DNS ditambahkan", "dns.entry.update": "DNS diubah",
    "dns.entry.delete": "DNS dihapus",
}
templates.env.globals.update(
    audit_names=AUDIT_NAMES, online=_online, hosts_from_rule=hosts_from_rule, route_state=route_state, host_url=host_url, days_left=days_left,
    asset_version=int(max(f.stat().st_mtime for f in _STATIC.iterdir())),
)


def _back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _csv(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


def _cf_fields(target: str) -> dict[str, bool]:
    return {"dns_public": target == "public", "dns_private": target == "private", "dns_tunnel": target == "tunnel"}


def _cf_routes(db: Session) -> list[Route]:
    """Route aktif yang meminta record di Cloudflare."""
    return list(db.scalars(select(Route).where(Route.enabled, or_(Route.dns_public, Route.dns_private, Route.dns_tunnel)).order_by(Route.name)))


def _err(e: ValidationError) -> str:
    return "; ".join(str(x.get("msg")).removeprefix("Value error, ") for x in e.errors())


def _backup_state(db: Session) -> dict:
    """Cadangan otomatis lewat Telegram: aktif atau tidak, kapan terakhir, dan apakah terlambat."""
    from ..telegram import _last_backup

    s = get_settings()
    on = bool(s.telegram_bot_token and s.telegram_chat_id)
    last = _last_backup(db) if on else None
    every = s.backup_interval_days
    # Pengiriman yang gagal dicoba lagi tiap jam, jadi beri kelonggaran sehari sebelum dianggap terlambat
    late = on and every > 0 and last is not None and utcnow() - last > timedelta(days=every + 1)
    return {"on": on, "last": last, "every": every, "late": late}


def attention(db: Session, nodes: list[Node], backup: dict) -> list[dict]:
    """Semua yang perlu ditindak, dari setiap menu. Urut: bermasalah dulu, lalu peringatan.

    Bot Telegram mengabarkan daftar yang sama. key: tetap selama masalahnya sama, supaya dikabarkan sekali.
    subject: bila sudah tidak ada (lihat telegram.alive), butirnya hilang tanpa kabar "sudah beres".
    ok: kabar saat butirnya hilang.
    """
    s = get_settings()
    out: list[dict] = []

    def item(level: str, area: str, title: str, text: str, url: str, action: str, when=None, *, key: str,
             subject: str = "", ok: str = "sudah beres") -> None:
        out.append({"level": level, "area": area, "title": title, "text": text, "url": url, "action": action,
                    "when": when, "key": key, "subject": subject, "ok": ok})

    # Node
    for n in nodes:
        link = f"/ui/nodes/{n.id}"
        if n.status == "pending":
            item("warn", "Node", n.name, f"({n.effective_internal_ip or 'IP tidak diketahui'}) ingin bergabung.",
                 link, "Tinjau", key=f"node:{n.id}:pending", subject=f"node:{n.id}", ok="sudah disetujui")
        if n.claim:
            item("warn", "Node", n.name, "Agent lain mendaftar dengan nama ini.", link, "Tinjau",
                 key=f"node:{n.id}:claim", subject=f"node:{n.id}", ok="sudah ditinjau")
        if n.status == "approved" and not _online(n):
            item("bad", "Node", n.name, "Agent tidak melapor, terakhir", link, "Lihat", when=n.last_seen,
                 key=f"node:{n.id}", subject=f"node:{n.id}", ok="online lagi")
    # Route di node aktif
    for n in nodes:
        if n.status != "approved":
            continue
        for r in n.routes:
            st = route_state(r)
            if st["level"] == "bad":
                item("bad", "Route", r.name, f"di {n.name}: {st['label']}. {st['help']}", f"/ui/routes/{r.id}",
                     "Perbaiki", key=f"route:{r.id}", subject=f"route:{r.id}", ok="jalan lagi")
            elif r.enabled and r.dns_internal and not is_ip(n.effective_internal_ip):
                item("warn", "Route", r.name, f"di {n.name}: record Pi-hole tidak dibuat karena IP internal node belum diketahui.",
                     f"/ui/nodes/{n.id}#setelan", "Isi IP", key=f"route:{r.id}:ip", subject=f"route:{r.id}")
            elif r.enabled and r.cf_target == "tunnel" and s.cloudflare_dns_on and not n.tunnel_on:
                item("warn", "Route", r.name, f"di {n.name}: record Cloudflare tidak dibuat karena tunnel node belum aktif.",
                     f"/ui/nodes/{n.id}#tunnel", "Atur tunnel", key=f"route:{r.id}:tunnel", subject=f"route:{r.id}")
            elif r.enabled and r.cf_target in ("public", "private") and s.cloudflare_dns_on and not is_ip(r.cf_ip):
                kind = "publik" if r.cf_target == "public" else "internal"
                item("warn", "Route", r.name, f"di {n.name}: record Cloudflare tidak dibuat karena IP {kind} node belum diisi.",
                     f"/ui/nodes/{n.id}#setelan", "Isi IP", key=f"route:{r.id}:ip", subject=f"route:{r.id}")
    # Tunnel
    for n in nodes:
        if n.status != "approved" or not (n.tunnel_enabled or n.tunnel_id):
            continue
        if problem := tunnel_problem(n):
            item("bad", "Tunnel", n.name, problem, f"/ui/nodes/{n.id}#tunnel", "Lihat", key=f"tunnel:{n.id}",
                 subject=f"node:{n.id}", ok="tunnel jalan lagi")
    # Traefik. Versi minor baru hanya dikabarkan lewat Telegram dan halaman node, supaya tidak mengganjal terus di sini
    for n in nodes:
        if n.status == "approved" and _online(n) and (p := node_problem(n))[0]:
            # Laporan node offline sudah usang, jadi butir ini hilang tanpa kabar saat node offline
            item(p[0], "Traefik", n.name, f"Traefik {p[1]}", f"/ui/nodes/{n.id}", "Lihat", key=f"traefik:{n.id}",
                 subject=f"node-online:{n.id}", ok="Traefik-nya jalan lagi")
    # Kuncinya memuat versi, jadi setiap rilis dikabarkan sekali. Setelah node tertua diperbarui, hilang tanpa kabar
    base = baseline(db)
    if patch := release_info(db, base)["patch"]:
        p = parse(patch)
        behind = [f"{', '.join(ns)} ({v})" for v, ns in node_versions(db).items()
                  if (x := parse(v)) and x[:2] == p[:2] and x < p]
        item("warn", "Traefik", f"Traefik {patch} sudah rilis.",
             (f"Belum dipasang di {'; '.join(behind)}. " if behind else "")
             + "Biasanya berisi perbaikan keamanan. Update lewat tab Pengaturan di halaman node.", "", "",
             key=f"traefik-patch:{patch}", subject=f"traefik-base:{base}")
    # Sertifikat
    out += cert_issues(db)
    # DNS
    pihole_on = bool(s.pihole_url and s.pihole_password)
    active = {"pihole": pihole_on, "cloudflare": s.cloudflare_dns_on}
    last = dns_sync.last_result
    for provider, label in (("cloudflare", "Cloudflare"), ("pihole", "Pi-hole")):
        errors = [e for e in (last.errors if last else []) if e.startswith(f"[{provider}]")]
        if errors:
            more = f" (dan {len(errors) - 1} error lainnya)" if len(errors) > 1 else ""
            item("bad", "DNS", f"Sync DNS {label} gagal:", errors[0][:300] + more, "/ui/dns", "Lihat DNS",
                 key=f"dns:{provider}", ok="berhasil lagi")
    if s.dns_dry_run and (pihole_on or s.cloudflare_dns_on):
        item("warn", "DNS", "Mode simulasi aktif.", "Record belum benar-benar dibuat sampai CP_DNS_DRY_RUN=false di server.",
             "/ui/dns", "Lihat DNS", key="dns-dry-run")
    conflicts = [c for c in dns_sync.hostname_conflicts(db, s) if active[c.provider]]
    if conflicts:
        names = sorted({c.name for c in conflicts})
        item("warn", "DNS", f"{len(names)} hostname diminta lebih dari satu node",
             ", ".join(names[:5]) + (", dan lainnya" if len(names) > 5 else "") + ". Tentukan node pemiliknya.",
             "/ui/dns", "Tinjau", key="dns-conflict")
    if pihole_on and (blocked := dns_sync.blocked_hostnames(db, s)):
        item("warn", "DNS", f"{len(blocked)} hostname dari label tidak didaftarkan ke Pi-hole",
             "karena domainnya tidak ada di CP_PIHOLE_DOMAINS: " + ", ".join(blocked[:5])
             + (", dan lainnya" if len(blocked) > 5 else "") + ".", "/ui/dns", "Lihat DNS", key="dns-blocked")
    if s.node_dns_domain.strip() and not s.node_dns_zone:
        item("warn", "DNS", "DNS node mati.", "CP_NODE_DNS_DOMAIN di server bukan domain yang benar, contoh: node.rs.local.",
             "", "", key="dns-node-domain")
    # Cadangan
    if backup["late"]:
        item("warn", "Cadangan", "Cadangan otomatis terlambat.",
             f"Seharusnya dikirim tiap {backup['every']} hari lewat Telegram. Periksa log server. Terakhir",
             "", "", when=backup["last"], key="backup-late", ok="sudah terkirim lagi")
    return sorted(out, key=lambda x: x["level"] != "bad")


@router.get("/")
def dashboard(request: Request, db: Session = Depends(get_db)):
    nodes = list(db.scalars(select(Node).order_by(Node.name)))
    approved = [n for n in nodes if n.status == "approved"]
    routes = [r for n in approved for r in n.routes if r.enabled]
    certs = list(db.scalars(select(Certificate).order_by(Certificate.not_after)))
    s = get_settings()
    backup = _backup_state(db)
    return templates.TemplateResponse(request, "dashboard.html", {
        "items": attention(db, nodes, backup), "s": s, "backup": backup,
        "summary": {
            "nodes": len(approved), "online": sum(1 for n in approved if _online(n)),
            "waiting": sum(1 for n in nodes if n.status == "pending" or n.claim),
            "disabled": sum(1 for n in nodes if n.status == "disabled"),
            "routes": len(routes), "routes_bad": sum(1 for r in routes if route_state(r)["level"] == "bad"),
            "routes_waiting": sum(1 for r in routes if route_state(r)["level"] == "warn"),
            "certs": len(certs), "cert_next": next((c for c in certs if days_left(c) >= 0), None),
            "dns_records": db.scalar(select(func.count()).select_from(DnsRecord)),
            "dns_on": bool(s.pihole_url and s.pihole_password) or s.cloudflare_dns_on,
        },
        "dns_last": dns_sync.last_result,
        "traffic": _traffic_chart(db, h=160),
        "recent": list(db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(8))),
    })


@router.get("/ui/nodes")
def nodes_page(request: Request, db: Session = Depends(get_db)):
    nodes = list(db.scalars(select(Node).order_by(Node.name)))
    traefik = {}
    for n in nodes:  # versi yang jalan, apakah container-nya jalan, dan rilis yang lebih baru
        if c := traefik_container(n):
            version = running_version(c) or "?"
            traefik[n.id] = {"version": version, "running": c.state == "running", "release": release_info(db, version)}
    return templates.TemplateResponse(request, "nodes.html", {"nodes": nodes, "traefik": traefik})


@router.get("/ui/add-node")
def add_node(request: Request):
    return templates.TemplateResponse(request, "add_node.html", {
        "server_url": public_url(request), "s": get_settings(),
    })


@router.get("/ui/nodes/{node_id}")
def node_detail(request: Request, node_id: int, db: Session = Depends(get_db), error: str = ""):
    node = db.get(Node, node_id)
    if node is None:
        raise HTTPException(404)
    import yaml
    cfg = yaml.safe_dump(redact_config(node_config(db, node)), sort_keys=False, allow_unicode=True)
    tr = traefik_container(node)
    ex = explain(db)
    version = running_version(tr) if tr else ""
    traefik = {"version": version, "base": ex["base"], "release": release_info(db, version or None),
               "problem": node_problem(node) if node.status == "approved" and _online(node) else ("", ""),
               "container": tr.name if tr else "", "upd": update_state(node), "choices": choices(db, node),
               "suggested": "",
               "advisories": {"patch": len((ex["patch"] or {}).get("advisories", [])),
                              "latest": len((ex["latest"] or {}).get("advisories", []))}}
    traefik["suggested"] = suggested(traefik["choices"], version or ex["base"])
    s = get_settings()
    tun = {"problem": tunnel_problem(node) if node.status == "approved" else "",
           "container": cloudflared_container(node),
           "remote": tunnel.remote_status(node) if node.tunnel_enabled and s.cloudflare_dns_on else "",
           "routes": [r for r in node.routes if r.cf_target == "tunnel"]}
    return templates.TemplateResponse(request, "node.html", {
        "node": node, "cfg": cfg, "error": error, "cf_dns": s.cloudflare_dns_on, "traefik": traefik, "tun": tun})


@router.post("/ui/nodes/{node_id}/tunnel")
def node_tunnel(node_id: int, action: str = Form(...), db: Session = Depends(get_db), user: str = Depends(require_admin)):
    """Aktifkan atau matikan Cloudflare Tunnel node ini."""
    node = db.get(Node, node_id)
    if node is None or action not in {"enable", "disable"}:
        raise HTTPException(400)
    try:
        if action == "enable":
            tunnel.enable(db, node, user)
        else:
            tunnel.disable(db, node, user)
    except tunnel.TunnelError as e:
        db.rollback()
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(e)) + "#tunnel")
    return _back(f"/ui/nodes/{node_id}?ok=tunnel-{'on' if action == 'enable' else 'off'}#tunnel")


@router.post("/ui/nodes/{node_id}")
def node_update(
    node_id: int, status: str = Form(...), internal_ip_override: str = Form(""),
    public_ip_override: str = Form(""), db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    node = db.get(Node, node_id)
    if node is None or status not in {"approved", "pending", "disabled"}:
        raise HTTPException(400)
    try:
        ips = NodePatch(internal_ip_override=internal_ip_override, public_ip_override=public_ip_override)
    except ValidationError as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(_err(e)) + "#setelan")
    node.status = status
    node.internal_ip_override, node.public_ip_override = ips.internal_ip_override, ips.public_ip_override
    audit(db, user, "node.update", f"{node.name} status={status}")
    refresh_node_config(db, node, user)
    db.commit()
    return _back(f"/ui/nodes/{node_id}?ok=node")


@router.post("/ui/nodes/{node_id}/traefik")
def node_traefik(
    node_id: int, version: str = Form(""), action: str = Form("update"),
    db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    """Minta agent node ini memasang versi Traefik pilihan admin, atau batalkan permintaannya."""
    node = db.get(Node, node_id)
    if node is None or action not in {"update", "cancel"}:
        raise HTTPException(400)
    back = f"/ui/nodes/{node_id}"
    if action == "cancel":
        node.traefik_request = ""
        audit(db, user, "traefik.cancel", node.name)
        db.commit()
        return _back(f"{back}?ok=traefik-cancel#setelan")
    if version not in choices(db, node):
        return _back(f"{back}?error=" + quote("Pilih versi dari daftar.") + "#setelan")
    if node.status != "approved":
        return _back(f"{back}?error=" + quote("Node belum disetujui.") + "#setelan")
    tr = traefik_container(node)
    if tr is None or tr.name != "cp-traefik":
        return _back(f"{back}?error=" + quote("Container cp-traefik dari installer tidak ada di node ini, "
                                              "jadi agent tidak bisa memperbaruinya.") + "#setelan")
    request_update(node, version, user)
    audit(db, user, "traefik.update", f"{node.name}: {running_version(tr) or '?'} -> {version}")
    db.commit()
    return _back(f"{back}?ok=traefik#setelan")


@router.post("/ui/nodes/{node_id}/claim")
def node_claim(
    node_id: int, claim: str = Form(""), decision: str = Form(""), db: Session = Depends(get_db),
    user: str = Depends(require_admin),
):
    node = db.get(Node, node_id)
    if node is None or decision not in {"approve", "reject"}:
        raise HTTPException(400)
    if not resolve_claim(db, node, claim, decision == "approve", user):
        return _back(f"/ui/nodes/{node_id}?error=" + quote("Permintaan itu sudah berganti. Periksa lagi yang terbaru."))
    return _back(f"/ui/nodes/{node_id}?ok=claim-{'approved' if decision == 'approve' else 'rejected'}")


@router.post("/ui/nodes/{node_id}/delete")
def node_delete(node_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    node = db.get(Node, node_id)
    if node:
        audit(db, user, "node.delete", node.name)
        tunnel.forget_node(db, node, user)
        db.delete(node)
        db.commit()
        dns_sync.request_dns_sync()
    return _back("/ui/nodes?ok=node-deleted")


@router.post("/ui/nodes/{node_id}/expose")
def expose_container(
    node_id: int, container_name: str = Form(...), hostnames: str = Form(...), port: str = Form(""),
    dns_internal: bool = Form(False), cf_target: str = Form("none"), db: Session = Depends(get_db), user: str = Depends(require_login),
):
    """Buat route manual untuk container yang tidak punya label."""
    name = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in container_name)
    try:
        data = RouteCreate(
            node_id=node_id, name=name, container_name=container_name, hostnames=_csv(hostnames),
            container_port=int(port) if port.strip().isdigit() else None, dns_internal=dns_internal,
            **_cf_fields(cf_target),
        )
        create_route(db, data, user)
    except ValidationError as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(_err(e))) + "#container")
    except HTTPException as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(e.detail)) + "#container")
    return _back(f"/ui/nodes/{node_id}?ok=created#route")


@router.post("/ui/nodes/{node_id}/routes")
def add_manual_route(
    node_id: int, name: str = Form(...), hostnames: str = Form(...), target_url: str = Form(...),
    skip_tls_verify: bool = Form(False), dns_internal: bool = Form(False), cf_target: str = Form("none"), db: Session = Depends(get_db), user: str = Depends(require_login),
):
    """Route ke layanan non-docker (mis. SIMRS di VM lain): target_url langsung."""
    try:
        create_route(db, RouteCreate(node_id=node_id, name=name.strip(), hostnames=_csv(hostnames),
                                     target_url=target_url.strip(), skip_tls_verify=skip_tls_verify,
                                     dns_internal=dns_internal, **_cf_fields(cf_target)), user)
    except ValidationError as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(_err(e))))
    except HTTPException as e:
        return _back(f"/ui/nodes/{node_id}?error=" + quote(str(e.detail)))
    return _back(f"/ui/nodes/{node_id}?ok=created#route")


def _own_certs(db: Session, r: Route) -> list[dict]:
    """Sertifikat milik sendiri yang cocok untuk tiap hostname route, dan apakah node-nya sudah diizinkan."""
    certs, out = list(db.scalars(select(Certificate))), []
    for h in hosts_from_rule(r.rule):
        allowed = best_certificate([c for c in certs if r.node in c.nodes], h)
        out.append({"host": h, "cert": allowed or best_certificate(certs, h), "allowed": allowed is not None})
    return out


def _dns_removal() -> str:
    """Nasib record DNS setelah route dihapus, sesuai pengaturan server."""
    s = get_settings()
    if not s.dns_delete_stale:
        return "Record DNS-nya tidak dihapus otomatis."
    wait = f"sekitar {s.dns_delete_delay // 60} menit" if s.dns_delete_delay >= 60 else "beberapa saat"
    return f"Record DNS-nya dihapus setelah {wait}."


@router.get("/ui/routes/{route_id}")
def route_edit(request: Request, route_id: int, db: Session = Depends(get_db), error: str = ""):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "route.html", {"r": r, "error": error, "own_certs": _own_certs(db, r),
        "dns_removal": _dns_removal(), "cf_dns": get_settings().cloudflare_dns_on, "access_lists": access_lists(db)})


@router.post("/ui/routes/{route_id}")
def route_save(
    route_id: int,
    rule: str = Form(""), target_url: str = Form(""), container_name: str = Form(""),
    container_port: str = Form(""), scheme: str = Form("http"), entrypoints: str = Form(""),
    middlewares: str = Form(""), cert_resolver: str = Form(""), priority: str = Form(""),
    tls: bool = Form(False), enabled: bool = Form(False), pass_host_header: bool = Form(False),
    skip_tls_verify: bool = Form(False), access_list_id: str = Form(""),
    dns_internal: bool = Form(False), cf_target: str = Form("none"), private_restrict: bool = Form(False),
    dns_proxied: str = Form(""),
    db: Session = Depends(get_db), user: str = Depends(require_login),
):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    try:
        data = RoutePatch(
            rule=rule.strip(), target_url=target_url.strip(), container_name=container_name.strip(),
            container_port=int(container_port) if container_port.strip().isdigit() else None,
            scheme=scheme, entrypoints=_csv(entrypoints), middlewares=_csv(middlewares),
            cert_resolver=cert_resolver.strip(), priority=int(priority) if priority.strip().lstrip("-").isdigit() else None,
            tls=tls, enabled=enabled, pass_host_header=pass_host_header, skip_tls_verify=skip_tls_verify,
            access_list_id=int(access_list_id) if access_list_id.isdigit() else None, dns_internal=dns_internal, private_restrict=private_restrict, **_cf_fields(cf_target),
            dns_proxied={"": None, "true": True, "false": False}.get(dns_proxied),
        )
    except ValidationError as e:
        return _back(f"/ui/routes/{route_id}?error=" + quote(str(_err(e))))
    try:
        patch_route(db, r, data, user)
    except HTTPException as e:
        return _back(f"/ui/routes/{route_id}?error=" + quote(str(e.detail)))
    return _back(f"/ui/routes/{route_id}?ok=saved")


@router.post("/ui/routes/{route_id}/delete")
def route_delete(route_id: int, db: Session = Depends(get_db), user: str = Depends(require_login)):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    node_id = r.node_id
    result = delete_route(db, r, user)
    return _back(f"/ui/nodes/{node_id}?ok={result}#route")


@router.post("/ui/routes/{route_id}/reset")
def route_reset(route_id: int, db: Session = Depends(get_db), user: str = Depends(require_login)):
    r = db.get(Route, route_id)
    if r is None:
        raise HTTPException(404)
    reset_route(db, r, user)
    return _back(f"/ui/routes/{route_id}?ok=reset")


# ---------- daftar akses ----------
@router.get("/ui/access")
def access_page(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "access_lists.html", {"lists": access_lists(db)})


def _access_form(request: Request, acl: AccessList | None, data: AccessInput | None = None, error: str = ""):
    if data is None:
        data = AccessInput(name=acl.name, satisfy_any=acl.satisfy_any, pass_auth=acl.pass_auth, allow=list(acl.allow),
                           users=[UserRow(u, original=u) for u in acl.usernames]) if acl else AccessInput(name="")
    return templates.TemplateResponse(request, "access_list.html", {"a": acl, "d": data, "error": error},
                                      status_code=422 if error else 200)


@router.get("/ui/access/new")
def access_new(request: Request):
    return _access_form(request, None)


@router.get("/ui/access/{acl_id}")
def access_edit(request: Request, acl_id: int, db: Session = Depends(get_db)):
    acl = db.get(AccessList, acl_id)
    if acl is None:
        raise HTTPException(404)
    return _access_form(request, acl)


# decorator terdalam didaftarkan lebih dulu, jadi "new" harus paling dekat ke fungsi
@router.post("/ui/access/{acl_id}")
@router.post("/ui/access/new")
def access_save(
    request: Request, acl_id: int | None = None, name: str = Form(""), satisfy: str = Form("all"),
    pass_auth: bool = Form(False), allow: list[str] = Form([]), user_name: list[str] = Form([]),
    user_pass: list[str] = Form([]), user_orig: list[str] = Form([]),
    db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    row = db.get(AccessList, acl_id) if acl_id is not None else AccessList()
    if row is None:
        raise HTTPException(404)
    # Setiap baris pengguna mengirim ketiga kolom (user_orig kosong untuk pengguna baru)
    if not len(user_name) == len(user_pass) == len(user_orig):
        raise HTTPException(400, "isian pengguna tidak lengkap")
    rows = [UserRow(n, p, o) for n, p, o in zip(user_name, user_pass, user_orig)]
    data = AccessInput(name=name, satisfy_any=satisfy == "any", pass_auth=pass_auth, allow=allow, users=rows)
    try:
        save_access_list(db, row, data, user)
    except AccessError as e:
        db.rollback()
        for u in data.users:
            u.password = ""  # jangan kirim balik password ke browser
        return _access_form(request, db.get(AccessList, acl_id) if acl_id is not None else None, data, str(e))
    return _back("/ui/access?ok=access")


@router.post("/ui/access/{acl_id}/delete")
def access_delete(request: Request, acl_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    acl = db.get(AccessList, acl_id)
    if acl is None:
        raise HTTPException(404)
    try:
        delete_access_list(db, acl, user)
    except AccessError as e:
        return _access_form(request, acl, error=str(e))
    return _back("/ui/access?ok=access-deleted")


# ---------- sertifikat ----------
_MAX_CERT_FILE = 256 * 1024


def _cert_input(file: UploadFile | None, text: str) -> bytes:
    data = file.file.read(_MAX_CERT_FILE + 1) if file and file.filename else b""
    if len(data) > _MAX_CERT_FILE:
        raise CertError(f"File {file.filename} terlalu besar untuk sebuah sertifikat.")
    return data if data.strip() else text.encode()


def _matching_routes(db: Session, cert: Certificate) -> list[dict]:
    """Route HTTPS yang hostname-nya dicakup sertifikat ini."""
    out = []
    for r in db.scalars(select(Route).where(Route.enabled, Route.tls).order_by(Route.name)):
        if any(best_certificate([cert], h) for h in hosts_from_rule(r.rule)):
            out.append({"route": r, "allowed": r.node in cert.nodes})
    return out


@router.get("/ui/certificates")
def certificates_page(request: Request, db: Session = Depends(get_db)):
    certs = list(db.scalars(select(Certificate).order_by(Certificate.name)))
    return templates.TemplateResponse(request, "certificates.html", {
        "certs": [{"c": c, "routes": _matching_routes(db, c), "order": acme_order(db, c)} for c in certs],
        "orders": list(db.scalars(select(AcmeOrder).where(AcmeOrder.certificate_id.is_(None)).order_by(AcmeOrder.id))),
        "busy": db.scalar(select(func.count()).select_from(AcmeOrder).where(AcmeOrder.status.in_(["pending", "running"]))),
        "cf": _cf_state(),
    })


# ---------- Cloudflare + Let's Encrypt ----------
def _cf_state(check: bool = False) -> dict:
    """Keadaan token dari env. check=True ikut bertanya ke Cloudflare, jadi hanya untuk halaman yang membutuhkannya."""
    s = get_settings()
    state = {"ready": bool(s.cloudflare_api_token), "dns": s.cloudflare_dns_on, "zones": [], "error": ""}
    if check and state["ready"]:
        try:
            state["zones"] = cloudflare.token_zones(s.cloudflare_api_token)
            if not state["zones"]:
                state["error"] = ("Token benar, tetapi tidak punya akses ke domain mana pun. "
                                  "Tambahkan izin Zone:Read dan DNS:Edit untuk domain Anda.")
        except Exception as e:
            state["error"] = f"Cloudflare menolak token ini atau tidak bisa dihubungi. {str(e)[:200]}"
    return state


@router.get("/ui/certificates/cloudflare")
def cloudflare_page(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "cloudflare.html", {"cf": _cf_state(check=True), "cf_routes": _cf_routes(db)})


def _le_page(request: Request, db: Session, domains: str | None = None, node_ids: list[int] | None = None,
             email: str | None = None, error: str = ""):
    nodes, cf = list(db.scalars(select(Node).order_by(Node.name))), _cf_state(check=True)
    if domains is None:
        domains = f"*.{cf['zones'][0]}, {cf['zones'][0]}" if len(cf["zones"]) == 1 else ""
    return templates.TemplateResponse(request, "letsencrypt.html", {
        "cf": cf, "nodes": nodes, "domains": domains, "error": error, "s": get_settings(),
        "email": app_settings.get(db, app_settings.ACME_EMAIL) if email is None else email,
        "node_ids": [n.id for n in nodes if n.status == "approved"] if node_ids is None else node_ids,
    }, status_code=422 if error else 200)


@router.get("/ui/certificates/letsencrypt")
def letsencrypt_page(request: Request, db: Session = Depends(get_db)):
    return _le_page(request, db)


@router.post("/ui/certificates/letsencrypt")
def letsencrypt_request(
    request: Request, domains: str = Form(""), email: str = Form(""), agree: bool = Form(False),
    nodes: list[int] = Form([]), db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    try:
        if not agree:
            raise CertError("Ketentuan layanan Let's Encrypt belum disetujui.")
        app_settings.put(db, app_settings.ACME_EMAIL, email.strip())
        create_order(db, re.split(r"[,\s]+", domains), nodes, user)
    except CertError as e:
        db.rollback()
        return _le_page(request, db, domains, nodes, email, str(e))
    return _back("/ui/certificates?ok=requested")


def _order(db: Session, order_id: int) -> AcmeOrder:
    order = db.get(AcmeOrder, order_id)
    if order is None:
        raise HTTPException(404)
    return order


@router.post("/ui/certificates/orders/{order_id}/retry")
def order_retry(order_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    order = _order(db, order_id)
    if order.status != "running":
        audit(db, user, "certificate.request", f"domain={','.join(order.domains)} (diminta ulang)")
        retry_now(db, order)
    return _back("/ui/certificates?ok=requested")


@router.post("/ui/certificates/orders/{order_id}/delete")
def order_delete(order_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    order = _order(db, order_id)
    if order.certificate_id is not None:
        raise HTTPException(409, "sertifikat sudah terbit, hapus dari halaman sertifikatnya")
    audit(db, user, "certificate.delete", f"permintaan domain={','.join(order.domains)}")
    db.delete(order)
    db.commit()
    return _back("/ui/certificates?ok=order-deleted")


def _cert_form(request: Request, db: Session, cert: Certificate | None, name: str = "", error: str = "",
               node_ids: list[int] | None = None):
    nodes = list(db.scalars(select(Node).order_by(Node.name)))
    if node_ids is None:
        node_ids = [n.id for n in cert.nodes] if cert else [n.id for n in nodes if n.status == "approved"]
    return templates.TemplateResponse(request, "certificate.html", {
        "c": cert, "name": name, "nodes": nodes, "node_ids": node_ids, "error": error, "s": get_settings(),
        "routes": _matching_routes(db, cert) if cert else [], "order": acme_order(db, cert) if cert else None,
    }, status_code=422 if error else 200)


@router.get("/ui/certificates/new")
def certificate_new(request: Request, db: Session = Depends(get_db)):
    return _cert_form(request, db, None)


@router.get("/ui/certificates/{cert_id}")
def certificate_edit(request: Request, cert_id: int, db: Session = Depends(get_db)):
    cert = db.get(Certificate, cert_id)
    if cert is None:
        raise HTTPException(404)
    return _cert_form(request, db, cert)


# decorator terdalam didaftarkan lebih dulu, jadi "new" harus paling dekat ke fungsi
@router.post("/ui/certificates/{cert_id}")
@router.post("/ui/certificates/new")
def certificate_save(
    request: Request, cert_id: int | None = None, name: str = Form(""), nodes: list[int] = Form([]),
    cert_file: UploadFile | None = File(None), cert_text: str = Form(""),
    chain_file: UploadFile | None = File(None), chain_text: str = Form(""),
    key_file: UploadFile | None = File(None), key_text: str = Form(""),
    db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    name = name.strip()
    row = db.get(Certificate, cert_id) if cert_id is not None else Certificate(name=name)
    if row is None:
        raise HTTPException(404)
    try:
        if cert_id is None:
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", name):
                raise CertError("Nama hanya boleh huruf, angka, titik, strip, atau garis bawah.")
            if db.scalar(select(Certificate).where(Certificate.name == name)):
                raise CertError(f"Nama '{name}' sudah dipakai. Untuk memperpanjang, buka sertifikat itu lalu ganti filenya.")
        save_certificate(db, row, user, node_ids=nodes, cert=_cert_input(cert_file, cert_text),
                         chain=_cert_input(chain_file, chain_text), key=_cert_input(key_file, key_text))
    except CertError as e:
        db.rollback()
        cert = db.get(Certificate, cert_id) if cert_id is not None else None
        return _cert_form(request, db, cert, name, str(e), nodes)
    return _back("/ui/certificates?ok=cert")


@router.post("/ui/certificates/{cert_id}/delete")
def certificate_delete(cert_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    cert = db.get(Certificate, cert_id)
    if cert is None:
        raise HTTPException(404)
    delete_certificate(db, cert, user)
    return _back("/ui/certificates?ok=cert-deleted")


def _host_urls(db: Session) -> dict[str, str]:
    """Hostname -> alamat yang bisa dibuka, dari route aktif. Bila ada beberapa, pilih yang path-nya terpendek."""
    urls: dict[str, str] = {}
    for r in db.scalars(select(Route).join(Node).where(Route.enabled, Node.status == "approved").order_by(Route.id)):
        for h in hosts_from_rule(r.rule):
            u = host_url(r, h)
            if u and (h not in urls or len(u) < len(urls[h])):
                urls[h] = u
    return urls


def _host_routes(db: Session) -> dict[str, list[Route]]:
    """Hostname -> route yang memakainya, termasuk yang nonaktif, untuk link ke editor."""
    out: dict[str, list[Route]] = {}
    for r in db.scalars(select(Route).order_by(Route.name, Route.id)):
        for h in hosts_from_rule(r.rule):
            out.setdefault(h, []).append(r)
    return out


@router.get("/ui/dns")
def dns_page(request: Request, db: Session = Depends(get_db), failed: bool = False, busy: bool = False, error: str = ""):
    records = list(db.scalars(select(DnsRecord).order_by(DnsRecord.provider, DnsRecord.name)))
    s = get_settings()
    active = {"pihole": bool(s.pihole_url and s.pihole_password), "cloudflare": s.cloudflare_dns_on}
    last = dns_sync.last_result
    errors = last.errors if last else []
    return templates.TemplateResponse(request, "dns.html", {
        "error": "Sync DNS lain sedang berjalan. Muat ulang halaman ini sebentar lagi." if busy
                 else "Sync DNS bermasalah, lihat rinciannya di bawah." if failed and errors else error,
        "entries": list(db.scalars(select(DnsEntry).order_by(DnsEntry.hostname))), "dns_removal": _dns_removal(),
        "failing": {p for p in active if any(e.startswith(f"[{p}]") for e in errors)},
        "records": records, "urls": _host_urls(db), "host_routes": _host_routes(db), "cf": get_settings().cloudflare_dns_on,
        "conflicts": [c for c in dns_sync.hostname_conflicts(db, s) if active[c.provider]],
        "blocked": dns_sync.blocked_hostnames(db, s) if active["pihole"] else [],
        "cf_state": _cf_state(),
        "cf_routes": _cf_routes(db),
        "last": last, "s": get_settings(),
    })


@router.post("/ui/dns/sync")
def dns_sync_now(db: Session = Depends(get_db)):
    try:
        res = dns_sync.sync_now(db)
    except dns_sync.SyncBusy:
        return _back("/ui/dns?busy=1")
    return _back("/ui/dns?failed=1" if res.errors else "/ui/dns?ok=dns")


@router.post("/ui/dns/move")
def dns_move(
    provider: str = Form(...), name: str = Form(...), node_id: int = Form(...), db: Session = Depends(get_db),
    user: str = Depends(require_admin),
):
    if not dns_sync.move_hostname(db, get_settings(), provider, name, node_id, user):
        raise HTTPException(409, "node itu tidak sedang meminta hostname ini")
    return _back("/ui/dns?ok=dns-moved")


@router.post("/ui/dns/entries")
def dns_entry_save(
    hostname: str = Form(""), ip: str = Form(""), pihole: bool = Form(False), cloudflare: bool = Form(False),
    proxied: bool = Form(False), db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    try:
        save_entry(db, hostname, ip, pihole, cloudflare, proxied, user)
    except EntryError as e:
        return _back("/ui/dns?error=" + quote(str(e)) + "#tambah")
    return _back("/ui/dns?ok=dns-entry#tambah")


@router.post("/ui/dns/entries/{entry_id}/delete")
def dns_entry_delete(entry_id: int, db: Session = Depends(get_db), user: str = Depends(require_admin)):
    e = db.get(DnsEntry, entry_id)
    if e is None:
        raise HTTPException(404)
    delete_entry(db, e, user)
    return _back("/ui/dns?ok=dns-entry-deleted#tambah")


TRAFFIC_NAMES = {"pihole": "Lokal", "cloudflare": "Publik"}


def _traffic_chart(db: Session, host: str = "", **size) -> dict | None:
    """Chart harian lokal + publik dari catatan di database; None bila Pi-hole dan Cloudflare belum diatur."""
    s = get_settings()
    on = [p for p, ok in (("pihole", s.pihole_url and s.pihole_password), ("cloudflare", s.cloudflare_api_token)) if ok]
    if not on:
        return None
    days, series = dns_traffic.daily(db, s, host)
    return chart.stacked(days, {p: series[p] for p in on}, TRAFFIC_NAMES, **size)


@router.get("/ui/traffic")
def traffic_page(request: Request, db: Session = Depends(get_db), refresh: bool = False, host: str = ""):
    t = dns_traffic.collect(db, get_settings(), refresh=refresh)
    host = host if host in t["hosts"] else ""
    if refresh:  # kembali ke alamat tanpa ?refresh supaya F5 tidak mengulanginya
        return _back("/ui/traffic" + (f"?host={quote(host)}" if host else ""))
    local = (t["pihole"] or {}).get("hosts", {})
    public = (t["cloudflare"] or {}).get("hosts", {})
    rows = [{"name": h, "local": local.get(h), "public": public.get(h), "in_local": h in local, "in_public": h in public}
            for h in t["hosts"]]
    rows.sort(key=lambda r: (-((r["local"] or 0) + (r["public"] or 0)), r["name"]))
    return templates.TemplateResponse(request, "traffic.html", {
        "t": t, "rows": rows, "urls": _host_urls(db), "host": host, "c": _traffic_chart(db, host)})


@router.get("/ui/audit")
def audit_page(request: Request, db: Session = Depends(get_db)):
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200)))
    return templates.TemplateResponse(request, "audit.html", {"rows": rows})


_MAX_BACKUP_FILE = 50 * 1024 * 1024


def _backup_page(request: Request, error: str = ""):
    return templates.TemplateResponse(request, "backup.html", {"blocked": restore_blocker(), "error": error},
                                      status_code=422 if error else 200)


@router.get("/ui/backup", dependencies=[Depends(require_admin)])
def backup_page(request: Request):
    return _backup_page(request)


@router.post("/ui/backup/restore", max_body_size=_MAX_BACKUP_FILE + 1024 * 1024)  # ditambah ruang untuk multipart
def backup_restore(
    request: Request, file: UploadFile | None = File(None),
    db: Session = Depends(get_db), user: str = Depends(require_admin),
):
    data = file.file.read(_MAX_BACKUP_FILE + 1) if file else b""
    if not data:
        return _backup_page(request, "File cadangan belum dipilih.")
    if len(data) > _MAX_BACKUP_FILE:
        return _backup_page(request, "File terlalu besar, maksimal 50 MB.")
    if data.startswith((b"SQLite format 3", b"\x1f\x8b")):
        return _backup_page(request, "File ini sudah diekstrak. Unggah file .db.gz.enc asli dari Telegram.")
    db.close()  # lepaskan transaksi yang dipakai saat memeriksa login
    try:
        restore_backup(data, user)
    except BackupError as e:
        return _backup_page(request, str(e))
    dns_sync.request_dns_sync()
    return _back("/?ok=restored")
