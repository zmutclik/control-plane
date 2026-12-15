"""Versi Traefik: versi tiap node, cek rilis GitHub, dan pemberitahuannya."""
import json

import httpx
from conftest import container, register, report
from test_telegram import bot, clock, tg, wait_alerts  # noqa: F401  (fixture)

from app import app_settings, traefik_version
from app.db import SessionLocal
from app.traefik_version import ReleaseChecker, baseline, compose_version, newest_per_minor, parse

TARGET = "v3.6.25"


def traefik(version=TARGET, state="running", name="cp-traefik", label=True):
    c = container(name, state=state, networks={"host": ""})
    c["image"] = f"traefik:{version}"
    if label:
        c["labels"] = {"org.opencontainers.image.version": version}
    return c


def releases(*tags):
    return [{"tag_name": t, "draft": False, "prerelease": "-rc" in t} for t in tags]


def store(db, *versions):
    app_settings.put(db, traefik_version._RELEASE, json.dumps({"checked": "2026-12-15T00:00:00", "versions": versions}))
    db.commit()


def test_installer_version_is_the_pinned_compose_tag():
    assert compose_version() == TARGET  # deploy/node/docker-compose.yml harus memakai versi lengkap
    assert parse("3.6.25") == (3, 6, 25) and parse("v3.6") is None and parse("latest") is None


def test_baseline_is_oldest_running_version(client, db):
    assert baseline(db) == TARGET  # belum ada node: tag compose
    report(client, register(client, "vm-a"), [traefik("v3.7.22")])
    report(client, register(client, "vm-b"), [traefik("v3.6.20")])
    report(client, register(client, "vm-c"), [traefik("v3.5.0", state="exited")])  # tidak jalan: tidak dihitung
    assert baseline(db) == "v3.6.20"


def test_newest_per_minor_skips_drafts_and_rc():
    got = newest_per_minor(releases("v3.8.0-rc.3", "v3.7.22", "v3.7.21", "v2.11.66") + [{"tag_name": "v3.9.0", "draft": True}])
    assert got == ["v3.7.22", "v2.11.66"]


def test_matching_node_is_quiet(client):
    report(client, register(client), [traefik(), container("whoami")])
    page = client.get("/").text
    assert "Semua baik" in page
    assert f"<h2>Traefik {TARGET}</h2>" in client.get("/ui/nodes/1").text


def test_other_versions_are_quiet_stopped_traefik_is_flagged(client):
    report(client, register(client, "vm-a"), [traefik("v3.7.22")])
    report(client, register(client, "vm-b"), [traefik(state="exited")])
    page = client.get("/").text
    assert "versi v3.7.22" not in page and "target v" not in page  # versi berbeda tidak dianggap masalah
    assert "Traefik tidak jalan (status exited)" in page


def test_node_without_traefik_container_is_unknown(client):
    report(client, register(client), [container("app"), container("whoami", networks={})])
    assert "Semua baik" in client.get("/").text


def test_new_patch_on_dashboard_new_minor_only_on_node_page(client, db):
    report(client, register(client), [traefik()])
    store(db, "v3.8.2", "v3.6.25")
    assert "Semua baik" in client.get("/").text
    assert '<option value="v3.8.2"' in client.get("/ui/nodes/1").text
    store(db, "v3.8.2", "v3.6.26")
    assert "Traefik v3.6.26 sudah rilis." in client.get("/").text


def github(status=200, body=None):
    calls = []

    def handler(req):
        calls.append(str(req.url))
        return httpx.Response(status, json=body if body is not None else releases("v3.8.2", "v3.6.26"))
    return httpx.Client(transport=httpx.MockTransport(handler)), calls


def test_checker_stores_result_and_keeps_it_when_github_fails(db):
    http, calls = github()
    checker = ReleaseChecker(SessionLocal, http)
    assert checker.due_in() == 0
    assert checker.check()
    assert checker.due_in() > 23 * 3600  # restart server tidak menghubungi GitHub lagi
    with SessionLocal() as s:
        info = traefik_version.release_info(s)
    assert (info["patch"], info["latest"], info["error"]) == ("v3.6.26", "v3.8.2", "")

    checker.http, _ = github(status=403, body={"message": "rate limit"})
    assert not checker.check()
    with SessionLocal() as s:
        info = traefik_version.release_info(s)
    assert info["patch"] == "v3.6.26" and "HTTPStatusError" in info["error"]
    assert calls == [traefik_version.RELEASES_URL]


def test_telegram_reports_versions_once(client, db, bot, tg, clock):  # noqa: F811
    token = register(client, "vm-a")
    report(client, token, [traefik("v3.6.20")])
    store(db, "v3.8.2", "v3.7.22", "v3.6.26")
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2  # satu pesan, ke dua chat
    msg = tg.texts()[0]
    assert "<b>vm-a</b>" not in msg
    assert "⚠️ [Traefik] <b>Traefik v3.6.26 sudah rilis.</b> Belum dipasang di vm-a (v3.6.20)." in msg
    assert "⚠️ [Traefik] <b>Traefik v3.8.2 sudah rilis.</b>" in msg and "v3.7.22" not in msg

    store(db, "v3.8.3", "v3.6.26")  # patch baru di minor yang sudah dikabarkan: diam
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2

    report(client, token, [traefik("v3.6.20", state="exited")])
    wait_alerts(bot, clock)
    assert tg.texts()[2].startswith("🔴 [Traefik] <b>vm-a</b> Traefik tidak jalan")
    report(client, token, [traefik()])
    wait_alerts(bot, clock)
    assert tg.texts()[4] == "✅ [Traefik] <b>vm-a</b> Traefik-nya jalan lagi."

    bot.handle({"update_id": 1, "message": {"chat": {"id": 42}, "text": "/status"}})
    bot.handle({"update_id": 2, "message": {"chat": {"id": 42}, "text": "/node"}})
    status, node = tg.texts()[-2:]
    assert "Traefik: v3.6.25 (vm-a); rilis baru: v3.6.26, v3.8.3" in status
    assert "Traefik v3.6.25" in node


BODY = """**Important:** Please read the [migration guide](https://doc.traefik.io/traefik/v3.6/migrate/v3/#v3626).

**CVE fixed:**
- Advisory [GHSA-aaaa-bbbb-cccc](https://github.com/traefik/traefik/security/advisories/GHSA-aaaa-bbbb-cccc)
- Advisory [GHSA-dddd-eeee-ffff](https://github.com/traefik/traefik/security/advisories/GHSA-dddd-eeee-ffff)

**Bug fixes:**
- **[k8s/gatewayapi]** Fix gateway thing ([#1](https://github.com/traefik/traefik/pull/1) @a)
- **[docker, k8s/crd, middleware]** Fix shared middleware ([#2](https://github.com/traefik/traefik/pull/2) @b)
- **[tls]** Fix [TLS](https://x) handshake <panic> ([#3](https://github.com/traefik/traefik/pull/3) @c)
- Bump golang.org/x/net to v0.57.0 ([#4](https://github.com/traefik/traefik/pull/4) @d)

**Documentation:**
- **[tls]** Document things ([#5](https://github.com/traefik/traefik/pull/5) @e)
"""


def test_summarize_keeps_what_matters_for_the_node():
    n = traefik_version.summarize({"tag_name": "v3.6.26", "body": BODY, "html_url": "https://gh/v3.6.26",
                                   "published_at": "2026-12-01T00:00:00Z"})
    assert n["advisories"] == ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]
    assert n["migration"] == "https://doc.traefik.io/traefik/v3.6/migrate/v3/#v3626"
    assert n["fixed"] == ["[tls] Fix TLS handshake <panic>", "Bump golang.org/x/net to v0.57.0",
                          "[docker, k8s/crd, middleware] Fix shared middleware"]  # yang campur ditaruh di belakang
    assert n["hidden"] == 1 and n["added"] == []


def github_full(advisory_status=200):
    calls = []

    def handler(req):
        calls.append(str(req.url))
        if "security-advisories" in str(req.url):
            gid = str(req.url).rsplit("/", 1)[-1]
            return httpx.Response(advisory_status, json={"summary": f"Bug {gid[-4:]} in TLS", "severity": "high"})
        return httpx.Response(200, json=[
            {"tag_name": "v3.8.2", "body": "**Bug fixes:**\n- **[acme]** Bump lego", "published_at": "2026-12-10T00:00:00Z"},
            {"tag_name": "v3.8.0", "body": "**Important:** [migration guide](https://doc.traefik.io/traefik/v3.8/migrate/v3/#v380).\n\n"
                                           "**Enhancement:**\n- **[middleware]** Add a tap middleware\n"
                                           "- **[k8s]** Kubernetes only\n\n**CVE fixed:**\n- Advisory GHSA-1111-2222-3333",
             "published_at": "2026-11-01T00:00:00Z"},
            {"tag_name": "v3.7.9", "body": "**CVE fixed:**\n- Advisory GHSA-4444-5555-6666", "published_at": "2026-10-01T00:00:00Z"},
            {"tag_name": "v3.7.8", "body": "", "published_at": "2026-09-01T00:00:00Z"},
            {"tag_name": "v3.6.26", "body": BODY, "html_url": "https://gh/v3.6.26", "published_at": "2026-08-01T00:00:00Z"},
            {"tag_name": "v3.6.25", "body": "**CVE fixed:**\n- Advisory GHSA-9999-9999-9999", "published_at": "2026-07-01T00:00:00Z"},
        ])
    return httpx.Client(transport=httpx.MockTransport(handler)), calls


def test_checker_stores_notes_and_advisories_once(db):
    http, calls = github_full()
    checker = ReleaseChecker(SessionLocal, http)
    assert checker.check()
    adv = [c for c in calls if "security-advisories" in c]
    assert len(adv) == 4  # GHSA-9999 milik v3.6.25 (baseline) tidak diambil
    with SessionLocal() as s:
        ex = traefik_version.explain(s)
    p, m = ex["patch"], ex["latest"]
    assert p["version"] == "v3.6.26" and [v for v, _ in p["releases"]] == ["v3.6.26"]
    assert [a["summary"] for a in p["advisories"]] == ["Bug cccc in TLS", "Bug ffff in TLS"]
    assert (m["minor"], m["last"], m["since"], m["releases_since"]) == ("v3.6", "v3.6.26", "2026-08-01", 4)
    assert {a["id"] for a in m["advisories"]} == {"GHSA-1111-2222-3333", "GHSA-4444-5555-6666"}
    assert [(x["minor"], x["added"]) for x in m["minors"]] == [("v3.7", []), ("v3.8", ["[middleware] Add a tap middleware"])]
    assert m["minors"][0]["migration"] == "" and m["minors"][1]["migration"].endswith("#v380")

    assert checker.due_in() > 0
    checker.check()  # advisory yang sudah diketahui tidak diambil lagi
    assert len([c for c in calls if "security-advisories" in c]) == 4

    with SessionLocal() as s:
        store(s, "v3.8.2", "v3.6.26")  # hasil cek versi lama, tanpa catatan rilis: dicek ulang sekarang
    assert checker.due_in() == 0


def test_checker_keeps_going_when_advisories_fail(db):
    http, calls = github_full(advisory_status=403)
    assert ReleaseChecker(SessionLocal, http).check()
    assert len([c for c in calls if "security-advisories" in c]) == 1  # berhenti pada kegagalan pertama
    with SessionLocal() as s:
        p = traefik_version.explain(s)["patch"]
    assert [a["id"] for a in p["advisories"]] == ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]


def test_telegram_alert_and_command_explain_why(client, db, bot, tg, clock):  # noqa: F811
    report(client, register(client, "vm-a"), [traefik()])
    ReleaseChecker(SessionLocal, github_full()[0]).check()
    wait_alerts(bot, clock)
    msg = tg.texts()[0]
    assert "<b>Traefik v3.6.26 sudah rilis.</b>" in msg and "<b>Kenapa update:</b>" in msg
    assert "🔒 <b>2 celah keamanan diperbaiki</b> (2 tinggi):" in msg
    assert 'tinggi</a>: Bug cccc in TLS' in msg
    assert "• [tls] Fix TLS handshake &lt;panic&gt;" in msg and "gateway thing" not in msg
    assert "(1 butir untuk Kubernetes/provider lain tidak ditampilkan)" in msg
    assert "<b>Traefik v3.8.2 sudah rilis.</b>" in msg
    assert "v3.6 tidak dapat rilis lagi sejak v3.6.26 (2026-08-01)" in msg
    assert "panduan migrasi v3.8</a>" in msg and "Kubernetes only" not in msg

    bot.handle({"update_id": 1, "message": {"chat": {"id": 42}, "text": "/traefik"}})
    reply = tg.texts()[-1]
    assert reply.startswith("Traefik di node: v3.6.25 (vm-a). Cek rilis") and "⚠️ <b>Patch v3.6.26</b>" in reply
    assert "ℹ️ <b>Versi baru v3.8.2</b>" in reply


def test_nodes_list_shows_traefik_version(client):
    report(client, register(client, "vm-a"), [traefik()])
    report(client, register(client, "vm-b"), [traefik("v3.7.22")])
    report(client, register(client, "vm-c"), [traefik(state="exited")])
    report(client, register(client, "vm-d"), [container("app")])
    rows = client.get("/ui/nodes").text.split("<tr>")[2:]
    cell = [r.split('data-l="Traefik">')[1].split("</td>")[0] for r in rows]
    assert cell[0] == f'<span class="num">{TARGET}</span>'
    assert cell[1] == '<span class="num">v3.7.22</span>'
    assert "tidak jalan" in cell[2]
    assert cell[3] == '<span class="num">-</span>'


def test_nodes_list_and_node_page_show_newer_releases(client, db):
    report(client, register(client, "vm-a"), [traefik("v3.6.20")])
    report(client, register(client, "vm-b"), [traefik("v3.7.22")])
    store(db, "v3.8.2", "v3.7.22", "v3.6.25")
    page = client.get("/ui/nodes").text
    assert '<span class="num">v3.6.20<span class="sub t-warn">patch v3.6.25</span></span>' in page
    assert '<span class="num">v3.7.22<span class="sub">terbaru v3.8.2</span></span>' in page
    assert "<p>Patch v3.6.25 sudah rilis.</p>" in client.get("/ui/nodes/1").text
    node = client.get("/ui/nodes/2").text
    assert "<p>Terbaru v3.8.2.</p>" in node and "v3.8.2 (terbaru)" in node
