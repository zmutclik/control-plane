"""Versi Traefik: target, versi yang jalan di tiap node, rilis terbaru di GitHub, dan update dari UI.

Target bawaan adalah tag image di deploy/node/docker-compose.yml. Admin bisa menggantinya di halaman node; installer
lalu membagikan compose dengan tag itu. Server tidak pernah memperbarui Traefik sendiri: admin meminta update per node,
dan agent di node itu membuat ulang container Traefik (lihat agent/cp_agent/traefik_update.py).
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path

import httpx
from sqlalchemy.orm import Session

from . import app_settings
from .db import SessionLocal
from .models import Container, Node, utcnow

log = logging.getLogger(__name__)
COMPOSE = Path(__file__).resolve().parents[2] / "deploy" / "node" / "docker-compose.yml"
RELEASES_URL = "https://api.github.com/repos/traefik/traefik/releases?per_page=100"
ADVISORY_URL = "https://api.github.com/repos/traefik/traefik/security-advisories/"
_RELEASE = "traefik_release"
TARGET = "traefik_target"  # target pilihan admin; kosong = tag di compose node
_EVERY = timedelta(days=1)
_RETRY = 3600  # detik, jeda setelah cek rilis gagal
_VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_ADVISORIES_PER_CHECK = 30  # GitHub tanpa token membatasi 60 permintaan per jam; sisanya diambil pada cek berikutnya
_ITEMS = 30  # butir per bagian yang disimpan dari tiap rilis
SEVERITY = {"critical": "kritis", "high": "tinggi", "medium": "sedang", "moderate": "sedang", "low": "rendah"}
Version = tuple[int, int, int]


def parse(v: str) -> Version | None:
    """Hanya versi lengkap: "v3.6.25" atau "3.6.25". Tag seperti "v3.6" atau "latest" tidak menyebut versi pastinya."""
    m = _VERSION.fullmatch((v or "").strip())
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def fmt(v: Version) -> str:
    return "v%d.%d.%d" % v


def target() -> str:
    """Versi yang dipasang installer dan dituju semua node: pilihan admin, atau tag image di compose node."""
    with SessionLocal() as db:
        chosen = parse(app_settings.get(db, TARGET))
    return fmt(chosen) if chosen else compose_target()


def set_target(db: Session, version: str) -> None:
    v = parse(version)
    app_settings.put(db, TARGET, "" if not v or fmt(v) == compose_target() else fmt(v))


def compose_tag(text: str, version: str) -> str:
    """Compose node dengan tag image Traefik diganti `version`."""
    return re.sub(r"^(\s*image:\s*traefik:)[^\s#]+", lambda m: m[1] + version, text, count=1, flags=re.M)


@lru_cache
def compose_target() -> str:
    """Tag image Traefik di compose node. Kosong bila bukan versi lengkap."""
    try:
        text = COMPOSE.read_text()
    except OSError:
        return ""
    m = re.search(r"^\s*image:\s*traefik:([^\s#]+)", text, re.M)
    v = parse(m[1]) if m else None
    return fmt(v) if v else ""


def _split(image: str) -> tuple[str, str]:
    """"docker.io/library/traefik:v3.6@sha256:..." -> ("docker.io/library/traefik", "v3.6")."""
    image = image.split("@", 1)[0]
    repo, sep, tag = image.rpartition(":")
    return (repo, tag) if sep and "/" not in tag else (image, "")


def traefik_container(node: Node) -> Container | None:
    """Container Traefik di node: cp-traefik dari installer, atau container lain dari image traefik."""
    found = [c for c in node.containers if _split(c.image)[0].rsplit("/", 1)[-1] == "traefik"]
    return next((c for c in found if c.name == "cp-traefik"), found[0] if found else None)


def running_version(c: Container) -> str:
    """Dari label image (versi pasti) atau, bila tidak ada, dari tag image."""
    raw = (c.labels or {}).get("org.opencontainers.image.version") or _split(c.image)[1]
    v = parse(raw)
    return fmt(v) if v else raw


def request_update(node: Node, version: str, user: str) -> None:
    """Minta agent node ini memasang Traefik `version`. Setiap permintaan punya id baru, jadi bisa diulang."""
    node.traefik_request = json.dumps({"version": version, "id": secrets.token_hex(6), "by": user[:40],
                                       "at": utcnow().isoformat(timespec="seconds")})


def update_state(node: Node) -> dict:
    """Permintaan update terakhir dan hasilnya menurut agent.

    state: "" (tidak ada permintaan), "waiting" (agent belum melapor hasilnya), "ok", atau "failed".
    supported: agent sudah bisa update Traefik (agent lama perlu installer dijalankan ulang sekali).
    """
    try:
        req = json.loads(node.traefik_request or "{}")
    except ValueError:
        req = {}
    host = node.host_info or {}
    res = host.get("traefik_update") if isinstance(host.get("traefik_update"), dict) else {}
    done = bool(req) and res.get("request") == req.get("id") and res.get("state") in ("ok", "failed")
    return {"request": req, "result": res if done else {},
            "state": "" if not req else res["state"] if done else "waiting",
            "supported": "traefik-update" in (host.get("features") or [])}


def agent_order(node: Node) -> dict:
    """Bagian jawaban laporan untuk agent: image yang diminta dan id permintaannya. Kosong bila tidak ada."""
    req = update_state(node)["request"]
    v = parse(str(req.get("version", "")))
    return {"image": f"traefik:{fmt(v)}", "request": str(req.get("id", ""))} if v and req.get("id") else {}


def choices(db: Session, node: Node | None = None) -> list[str]:
    """Versi yang bisa dipilih untuk node: versinya sekarang (atau target bila tidak diketahui), target, dan rilis
    terbaru tiap minor yang tidak lebih lama dari itu. Versi yang lebih lama tidak ditawarkan."""
    data = json.loads(app_settings.get(db, _RELEASE) or "{}")
    goal = parse(target())
    c = traefik_container(node) if node is not None else None
    base = (parse(running_version(c)) if c else None) or goal
    found = {v for s in data.get("versions", []) if (v := parse(s))} | ({goal} if goal else set())
    if base:
        found = {v for v in found if v >= base} | {base}
    return [fmt(v) for v in sorted(found, reverse=True)]


def suggested(options: list[str], current: str) -> str:
    """Pilihan awal: patch terbaru di minor node ini bila ada, selain itu versi terbaru, atau versi sekarang."""
    cur, vs = parse(current), [v for s in options if (v := parse(s))]
    if not cur:
        return options[0] if options else ""
    newer = [v for v in vs if v > cur]
    same = [v for v in newer if v[:2] == cur[:2]]
    return fmt(max(same or newer)) if newer else fmt(cur)


def node_problem(node: Node) -> tuple[str, str]:
    """(level, masalah) Traefik di node ini. Level kosong = baik, atau container Traefik tidak terlihat."""
    c = traefik_container(node)
    if c is None:
        return "", ""
    up = update_state(node)
    if up["state"] == "failed" and running_version(c) != up["request"].get("version"):
        res = up["result"]
        return "bad", (f"gagal diperbarui ke {up['request'].get('version')}, tetap {running_version(c) or '?'}: "
                       f"{res.get('error') or 'tanpa keterangan'}")
    if c.state != "running":
        return "bad", f"tidak jalan (status {c.state or 'tidak diketahui'}). Periksa di VM dengan docker logs {c.name}."
    want, have = target(), running_version(c)
    if want and have != want:
        return "warn", f"versi {have or 'tidak diketahui'}, target {want}. Update lewat tab Pengaturan di halaman node."
    return "", ""


def release_info(db: Session) -> dict:
    """Rilis yang lebih baru dari target.

    patch: versi patch terbaru di minor yang sama (biasanya perbaikan keamanan), latest: versi terbaru bila minor atau
    major-nya lebih baru. Keduanya kosong bila tidak ada, cek rilis dimatikan, atau target tidak diketahui.
    """
    data = json.loads(app_settings.get(db, _RELEASE) or "{}")
    out = {"patch": "", "latest": "", "error": data.get("error", ""),
           "checked": datetime.fromisoformat(data["checked"]) if data.get("checked") else None}
    cur = parse(target())
    found = [v for s in data.get("versions", []) if (v := parse(s))]
    if cur and found:
        patch = max((v for v in found if v[:2] == cur[:2]), default=cur)
        latest = max(found)
        out["patch"] = fmt(patch) if patch > cur else ""
        out["latest"] = fmt(latest) if latest[:2] > cur[:2] else ""
    return out


# Fitur yang tidak dipakai node: provider selain file, Kubernetes, observabilitas, plugin, dan dashboard
_UNUSED = {"docker", "docker/swarm", "ecs", "nomad", "consul", "consulcatalog", "kv", "redis", "hub", "http",
           "provider", "otel", "tracing", "metrics", "plugins", "webui", "api"}
_SECTION = re.compile(r"\*\*(.+?):?\*\*:?\s*$")
_ITEM = re.compile(r"-\s+(?:\*\*\[([^\]]+)\]\*\*\s*)?(.+)")
_PR = re.compile(r"\s*\(\[#\d+\]\([^)]*\)[^()]*\)\s*$")
_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_ADVISORY = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}|CVE-\d{4}-\d+")


def _unused(tags: list[str]) -> bool:
    return bool(tags) and all(t.startswith("k8s") or t in _UNUSED for t in tags)


def summarize(release: dict) -> dict:
    """Isi catatan rilis GitHub yang berguna untuk node ini.

    advisories: GHSA/CVE yang diperbaiki, added: fitur baru, fixed: perbaikan, hidden: butir untuk fitur yang tidak
    dipakai node (Kubernetes, provider lain, dst.). Dokumentasi dan lain-lain dibuang.
    """
    body = str(release.get("body") or "")
    m = re.search(r"\[migration guide\]\((https://[^)\s]+)\)", body, re.I)
    out = {"published": str(release.get("published_at") or ""), "url": str(release.get("html_url") or ""),
           "migration": m[1] if m else "", "advisories": [], "added": [], "fixed": [], "hidden": 0}
    section = ""
    for line in body.splitlines():
        line = line.strip()
        if (h := _SECTION.fullmatch(line)) and not line.startswith("-"):
            name = h[1].lower()
            section = "advisories" if "cve" in name else "added" if "enhancement" in name else \
                "fixed" if "bug" in name else ""
        elif section and (it := _ITEM.fullmatch(line)):
            if section == "advisories":
                out["advisories"] += [a for a in dict.fromkeys(_ADVISORY.findall(line)) if a not in out["advisories"]]
                continue
            tags = [t.strip() for t in (it[1] or "").split(",") if t.strip()]
            if _unused(tags):
                out["hidden"] += 1
            else:
                text = _LINK.sub(r"\1", _PR.sub("", it[2])).strip()
                out[section].append((any(_unused([t]) for t in tags),
                                     f"[{', '.join(tags)}] {text}" if tags else text))
    for k in ("added", "fixed"):  # yang juga menyangkut fitur tidak terpakai ditaruh di belakang
        out[k] = [t for _, t in sorted(out[k], key=lambda x: x[0])][:_ITEMS]
    return out


_UNUSED_TEXT = re.compile(r"kubernetes|k8s|ingress|gateway api|knative|wasm|plugin|yaegi|nomad|consul|ecs\b|etcd|redis|"
                          r"zookeeper|docker provider|swarm|dashboard|hub\b", re.I)


def _advisory_list(data: dict, ids: list[str]) -> list[dict]:
    """Advisory diurutkan: yang menyangkut fitur node dulu (unused False), lalu menurut tingkat bahaya."""
    rank = list(SEVERITY)
    known = data.get("advisories") or {}
    out = []
    for a in dict.fromkeys(ids):
        x = {"id": a, "url": f"https://github.com/traefik/traefik/security/advisories/{a}" if a.startswith("GHSA")
             else f"https://www.cve.org/CVERecord?id={a}", **(known.get(a) or {})}
        x["unused"] = bool(_UNUSED_TEXT.search(x.get("summary", "")))
        out.append(x)
    level = {k: i for i, k in enumerate(rank)}
    return sorted(out, key=lambda x: (x["unused"], level.get(x.get("severity", ""), len(rank))))


def explain(db: Session) -> dict:
    """Kenapa rilis yang lebih baru dari target perlu dipasang, dari catatan rilis yang disimpan ReleaseChecker.

    patch: rilis di minor yang sama sampai patch terbaru, beserta advisory yang diperbaiki.
    latest: minor/major baru: apakah minor target sudah tidak dapat rilis lagi, advisory yang diperbaiki di versi lebih
    baru sejak rilis terakhir minor target, dan fitur baru tiap minor.
    """
    data = json.loads(app_settings.get(db, _RELEASE) or "{}")
    info, notes, cur = release_info(db), data.get("notes") or {}, parse(target())
    out: dict = {"patch": None, "latest": None}
    if not cur:
        return out
    if info["patch"]:
        up = parse(info["patch"])
        rels = sorted((v for v in map(parse, notes) if v and v[:2] == cur[:2] and cur < v <= up))
        out["patch"] = {"version": info["patch"], "releases": [(fmt(v), notes[fmt(v)]) for v in rels],
                        "advisories": _advisory_list(data, [a for v in rels for a in notes[fmt(v)]["advisories"]])}
    if info["latest"]:
        last = max((v for s in data.get("versions", []) if (v := parse(s)) and v[:2] == cur[:2]), default=cur)
        since = (data.get("dates") or {}).get(fmt(last), "")
        newer = [(v, n) for s, n in notes.items() if (v := parse(s)) and v[:2] > cur[:2]]
        after = [(v, n) for v, n in newer if since and n["published"] > since]
        minors: dict[tuple[int, int], dict] = {}
        for v, n in sorted(newer):  # rilis .0 bisa sudah di luar 100 rilis terakhir; fiturnya lalu tidak diketahui
            m = minors.setdefault(v[:2], {"minor": "v%d.%d" % v[:2], "added": [], "hidden": 0, "migration": "",
                                          "url": "https://github.com/traefik/traefik/releases/tag/v%d.%d.0" % v[:2]})
            m["migration"] = m["migration"] or re.sub(r"#v[\d]+$", "", n["migration"])
            if v[2] == 0:
                m.update(url=n["url"] or m["url"], added=n["added"], hidden=n["hidden"],
                         migration=n["migration"] or m["migration"])
        out["latest"] = {"version": info["latest"], "minor": "v%d.%d" % cur[:2], "last": fmt(last),
                         "since": since[:10], "releases_since": len(after), "minors": list(minors.values()),
                         "advisories": _advisory_list(data, [a for _, n in sorted(after, reverse=True)
                                                             for a in n["advisories"]])}
    return out


def newest_per_minor(releases: list[dict]) -> list[str]:
    """Versi stabil terbaru dari tiap minor, tanpa draft dan release candidate."""
    best: dict[tuple[int, int], Version] = {}
    for r in releases:
        v = parse(str(r.get("tag_name", "")))
        if v and not r.get("draft") and not r.get("prerelease"):
            best[v[:2]] = max(best.get(v[:2], v), v)
    return [fmt(v) for v in sorted(best.values(), reverse=True)]


class ReleaseChecker(threading.Thread):
    """Cek rilis Traefik di GitHub sekali sehari. Hanya mencatat; pemberitahuan dikirim bot Telegram dan Dashboard."""

    def __init__(self, session_factory: Callable[[], Session], client: httpx.Client | None = None):
        super().__init__(daemon=True, name="traefik-release")
        self.session_factory = session_factory
        self.http = client or httpx.Client(timeout=30, follow_redirects=True)
        self._halt = threading.Event()

    def _load(self, db: Session) -> dict:
        return json.loads(app_settings.get(db, _RELEASE) or "{}")

    def due_in(self) -> float:
        """Detik sampai cek berikutnya. Waktu cek disimpan, jadi restart server tidak membuat GitHub dihubungi lagi."""
        with self.session_factory() as db:
            data = self._load(db)
        checked = data.get("checked")
        if not checked or "notes" not in data:  # hasil cek dari versi lama belum memuat catatan rilis
            return 0
        return max(0.0, (datetime.fromisoformat(checked) + _EVERY - utcnow()).total_seconds())

    def check(self) -> bool:
        try:
            r = self.http.get(RELEASES_URL, headers={"Accept": "application/vnd.github+json"})
            r.raise_for_status()
            releases = r.json()
            if not isinstance(releases, list):
                raise ValueError("jawaban GitHub bukan daftar rilis")
            releases = [x for x in releases if isinstance(x, dict)]
            versions, error = newest_per_minor(releases), ""
        except (httpx.HTTPError, ValueError) as e:
            versions, error = None, f"{type(e).__name__}: {e}"[:300]
            log.warning("cek rilis Traefik gagal: %s", error)
        with self.session_factory() as db:
            data = self._load(db)
            if versions is None:
                data["error"] = error  # hasil cek terakhir yang berhasil tetap dipakai
            else:
                notes = self._notes(releases)
                data = {"checked": utcnow().isoformat(timespec="seconds"), "versions": versions,
                        "dates": {str(x["tag_name"]): str(x.get("published_at") or "") for x in releases
                                  if str(x.get("tag_name")) in versions},
                        "notes": notes, "advisories": self._advisories(notes, data.get("advisories") or {})}
            app_settings.put(db, _RELEASE, json.dumps(data))
            db.commit()
        return versions is not None

    @staticmethod
    def _notes(releases: list[dict]) -> dict[str, dict]:
        """Catatan rilis stabil yang lebih baru dari target, sebagai penjelasan kenapa perlu update."""
        cur = parse(target())
        if not cur:
            return {}
        return {fmt(v): summarize(r) for r in releases
                if (v := parse(str(r.get("tag_name", "")))) and v > cur
                and not r.get("draft") and not r.get("prerelease")}

    def _advisories(self, notes: dict[str, dict], known: dict[str, dict]) -> dict[str, dict]:
        """Judul dan tingkat bahaya tiap advisory GHSA. Yang sudah pernah diambil tidak diambil lagi."""
        order = sorted(notes, key=lambda v: parse(v) or (0, 0, 0), reverse=True)
        wanted = list(dict.fromkeys(a for v in order for a in notes[v]["advisories"]))
        out = {a: known[a] for a in wanted if a in known}
        for a in [a for a in wanted if a not in out and a.startswith("GHSA")][:_ADVISORIES_PER_CHECK]:
            try:
                r = self.http.get(ADVISORY_URL + a, headers={"Accept": "application/vnd.github+json"})
                r.raise_for_status()
                d = r.json()
                out[a] = {"summary": str(d.get("summary") or "")[:300], "severity": str(d.get("severity") or ""),
                          "cve": str(d.get("cve_id") or "")}
            except (httpx.HTTPError, ValueError, AttributeError) as e:
                log.warning("advisory %s tidak terambil: %s", a, type(e).__name__)
                break  # biasanya batas permintaan GitHub; dicoba lagi pada cek berikutnya
        return out

    def run(self) -> None:
        while not self._halt.is_set():
            try:
                wait = self.due_in()
                if wait <= 0:
                    wait = _EVERY.total_seconds() if self.check() else _RETRY
            except Exception as e:  # database sibuk dan sejenisnya: coba lagi nanti
                log.warning("cek rilis Traefik: %s", type(e).__name__)
                wait = _RETRY
            self._halt.wait(min(wait, _RETRY))

    def stop(self) -> None:
        self._halt.set()
