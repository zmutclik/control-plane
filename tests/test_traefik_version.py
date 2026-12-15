"""Versi Traefik: target dari compose node, versi tiap node, cek rilis GitHub, dan pemberitahuannya."""
import json

import httpx
from conftest import container, register, report
from test_telegram import bot, clock, tg, wait_alerts  # noqa: F401  (fixture)

from app import app_settings, traefik_version
from app.db import SessionLocal
from app.traefik_version import ReleaseChecker, newest_per_minor, parse, target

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


def test_target_is_the_pinned_compose_tag():
    assert target() == TARGET  # deploy/node/docker-compose.yml harus memakai versi lengkap
    assert parse("3.6.25") == (3, 6, 25) and parse("v3.6") is None and parse("latest") is None


def test_newest_per_minor_skips_drafts_and_rc():
    got = newest_per_minor(releases("v3.8.0-rc.3", "v3.7.22", "v3.7.21", "v2.11.66") + [{"tag_name": "v3.9.0", "draft": True}])
    assert got == ["v3.7.22", "v2.11.66"]


def test_matching_node_is_quiet(client):
    report(client, register(client), [traefik(), container("whoami")])
    page = client.get("/").text
    assert "Semua baik" in page
    assert f"<dd>{TARGET} <span" in client.get("/ui/nodes/1").text


def test_old_or_stopped_traefik_is_flagged(client):
    report(client, register(client, "vm-a"), [traefik("v3.6", label=False)])
    report(client, register(client, "vm-b"), [traefik(state="exited")])
    page = client.get("/").text
    assert "Traefik versi v3.6, target v3.6.25. Jalankan ulang installer" in page
    assert "Traefik tidak jalan (status exited)" in page
    assert "versi v3.6, target" in client.get("/ui/nodes/1").text


def test_node_without_traefik_container_is_unknown(client):
    report(client, register(client), [container("app"), container("whoami", networks={})])
    assert "Semua baik" in client.get("/").text


def test_new_patch_on_dashboard_new_minor_only_on_node_page(client, db):
    report(client, register(client), [traefik()])
    store(db, "v3.8.2", "v3.6.25")
    assert "Semua baik" in client.get("/").text
    assert "rilis baru v3.8.2" in client.get("/ui/nodes/1").text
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
    assert "⚠️ [Traefik] <b>vm-a</b> Traefik versi v3.6.20, target v3.6.25" in msg
    assert "⚠️ [Traefik] <b>Traefik v3.6.26 sudah rilis.</b> Target sekarang v3.6.25" in msg
    assert "⚠️ [Traefik] <b>Traefik v3.8.2 sudah rilis.</b>" in msg and "v3.7.22" not in msg

    store(db, "v3.8.3", "v3.6.26")  # patch baru di minor yang sudah dikabarkan: diam
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 2

    report(client, token, [traefik("v3.6.20", state="exited")])  # peringatan menjadi masalah: dikabarkan lagi
    wait_alerts(bot, clock)
    assert tg.texts()[2].startswith("🔴 [Traefik] <b>vm-a</b> Traefik tidak jalan")
    report(client, token, [traefik("v3.6.20")])  # kembali menjadi peringatan: diam
    wait_alerts(bot, clock)
    assert len(tg.texts()) == 4

    report(client, token, [traefik()])
    wait_alerts(bot, clock)
    assert tg.texts()[4] == "✅ [Traefik] <b>vm-a</b> Traefik-nya sudah sesuai."

    bot.handle({"update_id": 1, "message": {"chat": {"id": 42}, "text": "/status"}})
    bot.handle({"update_id": 2, "message": {"chat": {"id": 42}, "text": "/node"}})
    status, node = tg.texts()[-2:]
    assert "Traefik: target v3.6.25, semua node sesuai; rilis baru: v3.6.26, v3.8.3" in status
    assert "Traefik v3.6.25" in node
