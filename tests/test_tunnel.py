"""Cloudflare Tunnel per node: server (API, ingress, DNS, Traefik) dan agent (cp-cloudflared)."""
import threading

import pytest
from app import tunnel
from app.config import Settings, get_settings
from app.dns import sync as dns_sync
from app.dns.sync import desired_records, run_sync
from app.models import Node, Route
from app.traefik import TUNNEL_ENTRYPOINT
from conftest import ADMIN, container, get_config, register, report
from cp_agent.tunnel import LABEL, NAME, TunnelError, TunnelRunner, tunnel_port
from test_dns import FakeProvider

TUNNEL_HOST = {"features": ["traefik-update", "tunnel"], "tunnel_port": 8099}


class FakeApi:
    """Cloudflare Tunnel tiruan, satu untuk seluruh tes (api_factory membuat 'klien' baru tiap kali)."""

    def __init__(self):
        self.tunnels: dict[str, dict] = {}
        self.calls: list[tuple] = []
        self.fail = ""

    def __call__(self, s, timeout=20):
        return self

    def _check(self):
        if self.fail:
            raise tunnel.TunnelError(self.fail)

    def create(self, name):
        self._check()
        tid = f"tid-{len(self.tunnels) + 1}"
        self.tunnels[tid] = {"name": name, "ingress": None, "status": "healthy"}
        self.calls.append(("create", name))
        return tid

    def token(self, tid):
        self._check()
        return f"token-of-{tid}"

    def put_ingress(self, tid, ingress):
        self._check()
        self.tunnels[tid]["ingress"] = ingress
        self.calls.append(("ingress", tid))

    def get(self, tid):
        self._check()
        return self.tunnels[tid]

    def delete(self, tid):
        self._check()
        self.tunnels.pop(tid, None)
        self.calls.append(("delete", tid))

    def close(self):
        pass


@pytest.fixture
def api(monkeypatch):
    fake = FakeApi()
    monkeypatch.setattr(tunnel, "api_factory", fake)
    monkeypatch.setattr(get_settings(), "cloudflare_api_token", "t")
    monkeypatch.setattr(dns_sync, "_trigger", threading.Event())  # worker server tidak ikut sync selama tes
    tunnel._status_cache.clear()
    return fake


def node_with_route(client, host=TUNNEL_HOST, labels=None):
    token = register(client)
    report(client, token, [container("app", labels or {"control-plane.host": "app.rsud.id"})],
           public_ip="203.0.113.5", host=host)
    return token


def enable(client):
    r = client.post("/ui/nodes/1/tunnel", data={"action": "enable"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return r.headers["location"]


def set_target(client, target, **extra):
    r = client.post("/ui/routes/1", follow_redirects=False, data={
        "rule": "Host(`app.rsud.id`)", "container_name": "app", "enabled": "true", "cf_target": target,
        "entrypoints": "websecure", "tls": "true", **extra})
    assert r.status_code == 303 and "error" not in r.headers["location"], r.headers["location"]


def cf(db):
    db.expire_all()
    return {d.name: (d.type, d.content, d.proxied) for d in desired_records(db, get_settings())["cloudflare"].values()}


def test_enable_sends_token_to_agent_and_route_goes_through_tunnel(client, db, api):
    token = node_with_route(client)
    assert enable(client).endswith("ok=tunnel-on#tunnel")
    node = db.get(Node, 1)
    assert node.tunnel_enabled and node.tunnel_id == "tid-1" and node.tunnel_name.startswith("cp-vm-b-")
    assert node.tunnel_token and "token-of" not in node.tunnel_token  # tersimpan terenkripsi
    assert report(client, token, [container("app", {"control-plane.host": "app.rsud.id"})],
                  host=TUNNEL_HOST)["tunnel"] == {"token": "token-of-tid-1"}

    set_target(client, "tunnel")
    assert cf(db) == {"app.rsud.id": ("CNAME", "tid-1.cfargotunnel.com", True)}
    routers = get_config(client, token)["config"]["http"]["routers"]
    t = routers["app-cp-tunnel"]
    assert t["entryPoints"] == [TUNNEL_ENTRYPOINT] and t["service"] == "app" and "tls" not in t
    assert t["priority"] > len(t["rule"])
    assert routers["app"]["entryPoints"] == ["websecure"]  # dari LAN tetap lewat Traefik biasa

    page = client.get("/ui/nodes/1").text
    assert "Matikan tunnel" in page and "Terhubung" in page and "Cloudflare tunnel" in page


def test_ingress_follows_routes_and_is_sent_once(client, db, api):
    token = node_with_route(client)
    enable(client)
    set_target(client, "tunnel")
    s = Settings(cloudflare_api_token="t")

    run_sync(db, s, [])
    assert api.tunnels["tid-1"]["ingress"] == [
        {"hostname": "app.rsud.id", "service": "http://127.0.0.1:8099"}, {"service": "http_status:404"}]
    run_sync(db, s, [])
    assert api.calls.count(("ingress", "tid-1")) == 1  # tidak berubah, tidak dikirim lagi

    set_target(client, "none")
    run_sync(db, s, [])
    assert api.tunnels["tid-1"]["ingress"] == [{"service": "http_status:404"}]
    assert "app-cp-tunnel" not in get_config(client, token)["config"]["http"]["routers"]


def test_disable_removes_token_and_tunnel(client, db, api):
    token = node_with_route(client)
    enable(client)
    set_target(client, "tunnel")
    r = client.post("/ui/nodes/1/tunnel", data={"action": "disable"}, follow_redirects=False)
    assert r.headers["location"].endswith("ok=tunnel-off#tunnel")
    db.expire_all()
    node = db.get(Node, 1)
    assert not node.tunnel_enabled and node.tunnel_id == "" and node.tunnel_token == ""
    assert ("delete", "tid-1") in api.calls
    assert report(client, token, [container("app", {"control-plane.host": "app.rsud.id"})])["tunnel"] == {"token": ""}
    assert cf(db) == {}
    assert "app-cp-tunnel" not in get_config(client, token)["config"]["http"]["routers"]


def test_failed_remote_delete_is_retried_by_sync(client, db, api):
    node_with_route(client)
    enable(client)
    api.fail = "Cloudflare sedang gangguan"
    client.post("/ui/nodes/1/tunnel", data={"action": "disable"})
    db.expire_all()
    assert db.get(Node, 1).tunnel_id == "tid-1"
    assert "Cloudflare sedang gangguan" in client.get("/").text  # Dashboard

    api.fail = ""
    run_sync(db, Settings(cloudflare_api_token="t"), [])
    db.expire_all()
    assert db.get(Node, 1).tunnel_id == "" and ("delete", "tid-1") in api.calls


def test_enable_refused_for_old_agent_or_compose(client, db, api):
    node_with_route(client, host={"features": ["traefik-update"]})
    loc = enable(client)
    assert "error=" in loc and not api.calls
    assert "Jalankan ulang perintah pemasangan" in client.get("/ui/nodes/1").text


def test_api_error_is_shown(client, db, api):
    node_with_route(client)
    api.fail = "Authentication error. Token perlu izin Account > Cloudflare Tunnel: Edit"
    assert "Cloudflare%20Tunnel" in enable(client)
    assert not db.get(Node, 1).tunnel_enabled


def test_route_tunnel_without_active_tunnel_warns(client, db, api):
    node_with_route(client)
    set_target(client, "tunnel")
    assert cf(db) == {}
    assert "tunnel node belum aktif" in client.get("/").text


def test_access_list_through_tunnel(client, db, api):
    token = node_with_route(client)
    enable(client)
    r = client.post("/ui/access/new", follow_redirects=False, data={
        "name": "kantor", "satisfy": "all", "allow": ["10.0.0.0/8"]})
    assert r.status_code == 303, r.text
    set_target(client, "tunnel", access_list_id="1")
    http = get_config(client, token)["config"]["http"]
    assert http["routers"]["app-cp-tunnel"]["middlewares"] == ["cp-access-1-ip-tunnel"]
    assert http["routers"]["app"]["middlewares"] == ["cp-access-1-ip"]
    mw = http["middlewares"]["cp-access-1-ip-tunnel"]["ipAllowList"]
    assert mw["sourceRange"] == ["10.0.0.0/8"] and "127.0.0.0/8" in mw["ipStrategy"]["excludedIPs"]

    # "Cukup salah satu": lewat tunnel selalu login, dari LAN IP cukup
    db.expire_all()
    client.post("/ui/access/1", data={"name": "kantor", "satisfy": "any", "allow": ["10.0.0.0/8"],
                                      "user_name": ["budi"], "user_pass": ["rahasia-panjang-1"], "user_orig": [""]})
    http = get_config(client, token)["config"]["http"]
    assert http["routers"]["app-cp-tunnel"]["middlewares"] == ["cp-access-1-auth"]
    assert "ClientIP" in http["routers"]["app"]["rule"]


def test_switch_public_to_tunnel_deletes_a_record_first(client, db, api):
    """Cloudflare menolak CNAME selama record A dengan nama sama masih ada."""
    class Strict(FakeProvider):
        def create(self, rec):
            if any(r.name == rec.name for r in self.records.values()):
                raise RuntimeError("An A, AAAA, or CNAME record with that host already exists")
            return super().create(rec)

    node_with_route(client, labels={"control-plane.host": "app.rsud.id", "control-plane.dns.public": "true"})
    provider, s = Strict("cloudflare"), Settings(cloudflare_api_token="t")
    run_sync(db, s, [provider])
    assert [(r.type, r.content) for r in provider.records.values()] == [("A", "203.0.113.5")]

    enable(client)
    set_target(client, "tunnel")
    res = run_sync(db, s, [provider])
    assert not res.errors, res.errors
    assert [(r.type, r.content, r.proxied) for r in provider.records.values()] == [("CNAME", "tid-1.cfargotunnel.com", True)]


def test_label_tunnel(client, db, api):
    node_with_route(client, labels={"control-plane.host": "app.rsud.id", "control-plane.dns.tunnel": "true",
                                    "control-plane.dns.public": "true"})
    r = db.get(Route, 1)
    assert r.dns_tunnel and not r.dns_public and r.cf_target == "tunnel"


def test_api_rejects_two_targets(client):
    node_with_route(client)
    r = client.patch("/api/routes/1", auth=ADMIN, json={"dns_public": True, "dns_tunnel": True})
    assert r.status_code == 422


def test_deleting_node_deletes_tunnel(client, db, api):
    node_with_route(client)
    enable(client)
    client.post("/ui/nodes/1/delete")
    assert ("delete", "tid-1") in api.calls


# ---------- agent ----------
class NotFound(Exception):
    pass


class FakeDockerApi:
    def __init__(self, containers=None):
        self.by_name = containers or {}
        self.calls = []

    def inspect_container(self, ref):
        if ref not in self.by_name:
            raise NotFound(ref)
        return self.by_name[ref]

    def pull(self, repo, tag):
        self.calls.append(("pull", f"{repo}:{tag}"))

    def create_host_config(self, **kw):
        return kw

    def create_container(self, **kw):
        self.calls.append(("create", kw))
        self.by_name[kw["name"]] = {"Id": "c1", "Config": {"Labels": kw["labels"]}, "State": {"Running": False}}
        return {"Id": "c1"}

    def start(self, ref):
        self.calls.append(("start", ref))
        for c in self.by_name.values():
            if ref in ("c1", NAME) and c.get("Id") == "c1":
                c["State"] = {"Running": True}

    def remove_container(self, ref, force=False):
        self.calls.append(("remove", ref))
        self.by_name.pop(ref)


class FakeDocker:
    def __init__(self, api):
        self.api = api


def test_runner_creates_keeps_replaces_and_removes():
    api = FakeDockerApi()
    run = TunnelRunner(FakeDocker(api), image="cloudflare/cloudflared:2026.1.0")
    assert run.ensure("tok-a") == "dibuat"
    _, kw = api.calls[-2]
    assert ("pull", "cloudflare/cloudflared:2026.1.0") in api.calls
    assert kw["environment"] == {"TUNNEL_TOKEN": "tok-a"} and "tok-a" not in str(kw["command"])
    assert kw["host_config"]["network_mode"] == "host" and "tok-a" not in kw["labels"][LABEL]

    n = len(api.calls)
    assert run.ensure("tok-a") == "" and len(api.calls) == n  # sudah sesuai

    assert run.ensure("tok-b") == "dibuat"
    assert ("remove", NAME) in api.calls[n:]

    assert run.ensure("") == "dihapus" and NAME not in api.by_name
    assert run.ensure("") == ""


def test_runner_leaves_foreign_container_alone():
    api = FakeDockerApi({NAME: {"Id": "x", "Config": {"Labels": {}}, "State": {"Running": True}}})
    run = TunnelRunner(FakeDocker(api))
    assert run.ensure("") == ""
    with pytest.raises(TunnelError):
        run.ensure("tok")
    assert NAME in api.by_name and not any(c[0] == "remove" for c in api.calls)


def test_tunnel_port_from_traefik_command():
    traefik = {"Config": {"Cmd": ["--entrypoints.websecure.address=:443",
                                  "--entrypoints.cp-tunnel.address=127.0.0.1:8099"]}}
    assert tunnel_port(FakeDockerApi({"cp-traefik": traefik})) == 8099
    assert tunnel_port(FakeDockerApi({"cp-traefik": {"Config": {"Cmd": ["--entrypoints.web.address=:80"]}}})) == 0
    assert tunnel_port(FakeDockerApi()) == 0


def test_agent_runs_cloudflared_from_server(client, tmp_path, api):
    from cp_agent.main import Agent, AgentConfig
    from test_agent import ATTRS
    from test_agent import FakeDocker as ListDocker

    class Docker(ListDocker):
        def __init__(self):
            super().__init__([ATTRS])
            self.api = FakeDockerApi({"cp-traefik": {"Config": {"Cmd": ["--entrypoints.cp-tunnel.address=127.0.0.1:8099"]}}})

    docker = Docker()
    cfg = AgentConfig(server_url="http://testserver", enroll_token="enroll-123", node_name="vm-t",
                      internal_ip="10.0.0.12", traefik_file=tmp_path / "cp.yml", state_dir=tmp_path / "state")
    agent = Agent(cfg, docker_client=docker, http=client)
    agent.sync_once()
    assert NAME not in docker.api.by_name
    enable_resp = client.post("/ui/nodes/1/tunnel", data={"action": "enable"}, follow_redirects=False)
    assert "ok=tunnel-on" in enable_resp.headers["location"]
    agent.sync_once()
    assert docker.api.by_name[NAME]["State"]["Running"]
