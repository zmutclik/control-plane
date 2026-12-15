"""Update Traefik dari halaman node: permintaan admin, agent membuat ulang container, dan kembali bila gagal."""
import io
import json
import tarfile

import pytest
from conftest import ADMIN, container, register, report

from app import app_settings
from app.db import SessionLocal
from app.models import Node
from app.traefik_version import TARGET, compose_target, target
from cp_agent.main import Agent, AgentConfig
from cp_agent.traefik_update import NAME, OLD, TraefikUpdater, UpdateError, clone_args

OLD_IMAGE = {"Id": "sha256:old", "Config": {
    "Env": ["PATH=/usr/bin"], "Entrypoint": ["/entrypoint.sh"], "Cmd": ["traefik"], "ExposedPorts": {"80/tcp": {}},
    "Labels": {"org.opencontainers.image.version": "v3.6.25", "org.opencontainers.image.title": "Traefik"}}}


def traefik_attrs(image="traefik:v3.6.25", cid="c-old"):
    return {
        "Id": cid, "Name": f"/{NAME}", "Image": "sha256:old",
        "Config": {"Image": image, "Env": ["PATH=/usr/bin", "TZ=Asia/Jakarta"], "Entrypoint": ["/entrypoint.sh"],
                   "Cmd": ["--entrypoints.web.address=:80", "--providers.file.directory=/etc/traefik/dynamic"],
                   "ExposedPorts": {"80/tcp": {}},
                   "Labels": {"org.opencontainers.image.version": "v3.6.25", "org.opencontainers.image.title": "Traefik",
                              "com.docker.compose.service": "traefik", "com.docker.compose.project": "node"}},
        "HostConfig": {"NetworkMode": "host", "RestartPolicy": {"Name": "unless-stopped"},
                       "Mounts": [{"Type": "volume", "Source": "cp-agent-dynamic", "Target": "/etc/traefik/dynamic"}]},
        "NetworkSettings": {"Networks": {"host": {}}},
        "State": {"Running": True, "Status": "running"},
    }


class NotFound(Exception):
    pass


class FakeAPI:
    """Docker tiruan yang cukup untuk update: container berdasarkan nama, dengan perilaku image baru yang diatur."""

    def __init__(self, new_runs=True, pull_fails=False):
        self.by_name = {NAME: traefik_attrs()}
        self.new_runs, self.pull_fails = new_runs, pull_fails
        self.calls, self.created = [], None

    def _get(self, ref):
        for name, c in self.by_name.items():
            if ref in (name, c["Id"]):
                return name, c
        raise NotFound(ref)

    def inspect_container(self, ref):
        return self._get(ref)[1]

    def inspect_image(self, ref):
        return OLD_IMAGE

    def pull(self, repo, tag):
        self.calls.append(("pull", f"{repo}:{tag}"))
        if self.pull_fails:
            raise RuntimeError("manifest unknown")

    def rename(self, ref, new):
        name, c = self._get(ref)
        self.by_name[new] = self.by_name.pop(name)
        self.calls.append(("rename", name, new))

    def stop(self, ref, timeout=10):
        self._get(ref)[1]["State"] = {"Running": False, "Status": "exited"}
        self.calls.append(("stop", ref))

    def start(self, ref):
        name, c = self._get(ref)
        ok = c["Id"] != "c-new" or self.new_runs
        c["State"] = {"Running": ok, "Status": "running" if ok else "exited", "ExitCode": 0 if ok else 1}
        self.calls.append(("start", name))

    def create_container(self, **kw):
        self.created = kw
        self.by_name[kw["name"]] = {"Id": "c-new", "Config": {"Image": kw["image"]}, "State": {"Running": False}}
        return {"Id": "c-new"}

    def connect_container_to_network(self, *a, **kw):
        pass

    def remove_container(self, ref, force=False):
        name, _ = self._get(ref)
        del self.by_name[name]
        self.calls.append(("remove", name))

    def logs(self, ref, tail=5):
        return b"level=fatal msg=\"command traefik error: field not found\""


class FakeDocker:
    def __init__(self, api):
        self.api = api


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def updater(api, ports_open=True):
    clock = Clock()
    return TraefikUpdater(FakeDocker(api), (80, 443), clock=clock, sleep=clock.sleep, port_open=lambda p: ports_open)


def test_clone_keeps_settings_and_drops_old_image_defaults():
    args = clone_args(traefik_attrs(), OLD_IMAGE, "traefik:v3.8.2")
    assert args["image"] == "traefik:v3.8.2" and args["name"] == NAME
    assert args["labels"] == {"com.docker.compose.service": "traefik", "com.docker.compose.project": "node"}
    assert args["environment"] == ["TZ=Asia/Jakarta"]
    assert args["entrypoint"] is None and args["command"][0] == "--entrypoints.web.address=:80"
    assert args["host_config"]["Mounts"][0]["Source"] == "cp-agent-dynamic"
    assert args["networking_config"] is None and args["_more_networks"] == {}  # jaringan host


def test_update_replaces_container():
    api = FakeAPI()
    assert updater(api).update("traefik:v3.8.2") == "berhasil"
    assert api.by_name[NAME]["Config"]["Image"] == "traefik:v3.8.2" and OLD not in api.by_name
    assert api.calls[0] == ("pull", "traefik:v3.8.2")
    assert updater(api).update("traefik:v3.8.2") == "sudah versi ini"


@pytest.mark.parametrize("new_runs,ports_open,why", [(False, True, "container berhenti"),
                                                     (True, False, "port 80, 443 tidak menjawab")])
def test_failed_update_puts_old_container_back(new_runs, ports_open, why):
    api = FakeAPI(new_runs=new_runs)
    with pytest.raises(UpdateError, match=why) as e:
        updater(api, ports_open).update("traefik:v3.8.2")
    assert "field not found" in str(e.value)  # log container baru ikut dilaporkan
    assert api.by_name[NAME]["Id"] == "c-old" and api.by_name[NAME]["State"]["Running"]
    assert OLD not in api.by_name


def test_pull_failure_leaves_traefik_alone():
    api = FakeAPI(pull_fails=True)
    with pytest.raises(UpdateError, match="tidak bisa ditarik"):
        updater(api).update("traefik:v9.9.9")
    assert [c[0] for c in api.calls] == ["pull"]


@pytest.mark.parametrize("image", ["traefik:latest", "evil/traefik:v3.8.2", "traefik:v3.8", "traefik:v3.8.2;rm"])
def test_only_official_full_versions_are_accepted(image):
    with pytest.raises(UpdateError, match="ditolak"):
        updater(FakeAPI()).update(image)


def test_recover_after_agent_died_mid_update():
    api = FakeAPI()
    api.rename(NAME, OLD)
    api.stop(OLD)
    api.by_name[NAME] = {"Id": "c-new", "Config": {"Image": "traefik:v3.8.2"}, "State": {"Running": False}}
    updater(api).recover()
    assert api.by_name[NAME]["Id"] == "c-old" and api.by_name[NAME]["State"]["Running"] and OLD not in api.by_name

    api = FakeAPI()  # container baru sudah jalan: tinggal hapus yang lama
    api.rename(NAME, OLD)
    api.by_name[NAME] = {"Id": "c-new", "Config": {"Image": "traefik:v3.8.2"}, "State": {"Running": True}}
    updater(api).recover()
    assert api.by_name[NAME]["Id"] == "c-new" and OLD not in api.by_name


# ---------- server + agent ----------
def traefik_container(version="v3.6.25"):
    c = container(NAME, networks={"host": ""})
    c["image"] = f"traefik:{version}"
    c["labels"] = {"org.opencontainers.image.version": version}
    return c


class AgentDocker:
    """Docker tiruan untuk Agent: daftar container (dari FakeAPI) dan api untuk update."""

    def __init__(self, api):
        self.api = api

    def info(self):
        return {}

    @property
    def containers(self):
        api = self.api

        class _C:
            def list(self, all=False):
                out = []
                for name, c in api.by_name.items():
                    image = c["Config"]["Image"]
                    out.append(type("C", (), {"attrs": {
                        "Id": c["Id"], "Name": f"/{name}", "State": {"Status": "running" if c["State"]["Running"] else "exited"},
                        "Config": {"Image": image, "Labels": {"org.opencontainers.image.version": image.split(":")[1]}},
                        "HostConfig": {"NetworkMode": "host"}, "NetworkSettings": {"Networks": {"host": {}}}}})())
                return out
        return _C()


def make_agent(client, tmp_path, api):
    cfg = AgentConfig(server_url="http://testserver", enroll_token="enroll-123", node_name="vm-a", internal_ip="10.0.0.5",
                      traefik_file=tmp_path / "dyn" / "cp.yml", state_dir=tmp_path / "state")
    agent = Agent(cfg, docker_client=AgentDocker(api), http=client)
    clock = Clock()
    agent.updater = TraefikUpdater(AgentDocker(api), (80, 443), clock=clock, sleep=clock.sleep, port_open=lambda p: True)
    return agent


def store_versions(db, *versions):
    app_settings.put(db, "traefik_release", json.dumps({"checked": "2026-12-15T00:00:00", "versions": versions}))
    db.commit()


def test_admin_updates_node_from_ui(client, db, tmp_path):
    api = FakeAPI()
    agent = make_agent(client, tmp_path, api)
    agent.sync_once()
    store_versions(db, "v3.8.2", "v3.7.22", "v3.6.25", "v2.11.66")
    page = client.get("/ui/nodes/1").text
    assert "Update Traefik node ini" in page and '<option value="v3.8.2"' in page and "v2.11.66" not in page

    r = client.post("/ui/nodes/1/traefik", data={"version": "v3.8.2"}, follow_redirects=False)
    assert r.status_code == 303 and "ok=traefik#setelan" in r.headers["location"]
    assert "Menunggu agent" in client.get("/ui/nodes/1").text

    agent.sync_once()  # menerima permintaan dan memasangnya
    assert api.by_name[NAME]["Config"]["Image"] == "traefik:v3.8.2"
    agent.sync_once()  # melapor hasilnya
    page = client.get("/ui/nodes/1").text
    assert "Update ke v3.8.2 berhasil" in page
    assert "versi v3.8.2, target v3.6.25" in client.get("/").text  # target belum diganti
    assert "Jadikan v3.8.2 target semua node" in page

    pulls = len([c for c in api.calls if c[0] == "pull"])
    agent.sync_once()  # permintaan yang sama tidak dijalankan lagi
    assert len([c for c in api.calls if c[0] == "pull"]) == pulls

    client.post("/ui/nodes/1/traefik", data={"version": "v3.8.2", "action": "target"})
    assert target() == "v3.8.2" and "Semua baik" in client.get("/").text
    audit = client.get("/ui/audit").text
    assert "Update Traefik diminta" in audit and "Target Traefik diganti" in audit


def test_failed_update_is_reported_and_can_be_cancelled(client, db, tmp_path):
    api = FakeAPI(new_runs=False)
    agent = make_agent(client, tmp_path, api)
    agent.sync_once()
    store_versions(db, "v3.8.2", "v3.6.25")
    client.post("/ui/nodes/1/traefik", data={"version": "v3.8.2", "make_target": "true"})
    assert target() == "v3.8.2"
    agent.sync_once()
    agent.sync_once()
    assert api.by_name[NAME]["Config"]["Image"] == "traefik:v3.6.25"
    page = client.get("/").text
    assert "Traefik gagal diperbarui ke v3.8.2, tetap v3.6.25: container berhenti" in page
    assert "Update ke v3.8.2 gagal" in client.get("/ui/nodes/1").text

    client.post("/ui/nodes/1/traefik", data={"action": "cancel"})
    assert "gagal diperbarui" not in client.get("/").text
    assert "versi v3.6.25, target v3.8.2" in client.get("/").text


def test_update_request_is_validated(client, db):
    report(client, register(client, "vm-a"), [traefik_container()])
    store_versions(db, "v3.8.2", "v3.6.25")
    r = client.post("/ui/nodes/1/traefik", data={"version": "v9.9.9"}, follow_redirects=False)
    assert "Pilih%20versi" in r.headers["location"]
    with SessionLocal() as s:
        assert s.get(Node, 1).traefik_request == ""

    report(client, register(client, "vm-b"), [container("traefik", networks={"host": ""})])
    r = client.post("/ui/nodes/2/traefik", data={"version": "v3.8.2"}, follow_redirects=False)
    assert "cp-traefik" in r.headers["location"]


def test_operator_cannot_update(client, db, anon):
    report(client, register(client), [traefik_container()])
    store_versions(db, "v3.8.2", "v3.6.25")
    client.cookies.clear()
    assert client.post("/login", data={"username": "operator", "password": "secret-op", "next": "/"},
                       follow_redirects=False).status_code == 303
    r = client.post("/ui/nodes/1/traefik", data={"version": "v3.8.2"}, follow_redirects=False)
    assert r.status_code == 403
    with SessionLocal() as s:
        assert s.get(Node, 1).traefik_request == ""


def test_old_agent_gets_order_but_page_explains(client, db):
    token = register(client)
    report(client, token, [traefik_container()])
    store_versions(db, "v3.8.2", "v3.6.25")
    client.post("/ui/nodes/1/traefik", data={"version": "v3.8.2"})
    r = client.post("/api/agent/report", json={"containers": [traefik_container()]},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.json()["traefik"]["image"] == "traefik:v3.8.2"
    assert "belum bisa update Traefik" in client.get("/ui/nodes/1").text


def test_installer_bundle_uses_chosen_target(client, db):
    def compose():
        r = client.get("/install/node.tar.gz", headers={"Authorization": "Bearer enroll-123"})
        with tarfile.open(fileobj=io.BytesIO(r.content)) as tar:
            return tar.extractfile("deploy/node/docker-compose.yml").read().decode()

    assert f"image: traefik:{compose_target()}" in compose()
    app_settings.put(db, TARGET, "v3.8.2")
    db.commit()
    text = compose()
    assert "    image: traefik:v3.8.2\n" in text and "container_name: cp-traefik" in text


def test_choices_start_from_node_version(client, db):
    report(client, register(client), [traefik_container("v3.7.22")])
    store_versions(db, "v3.8.2", "v3.7.22", "v3.6.25", "v3.5.6")
    page = client.get("/ui/nodes/1").text
    assert '<option value="v3.8.2" selected>' in page  # versi node sudah patch terbaru: tawarkan minor berikutnya
    assert '<option value="v3.7.22" >v3.7.22 (sekarang)' in page
    assert 'value="v3.6.25"' not in page.split('id="tv"')[1].split("</select>")[0]  # target lebih lama: tidak ditawarkan
    assert "v3.5.6" not in page
    assert "Jadikan v3.7.22 target semua node" in page

    store_versions(db, "v3.8.2", "v3.7.23", "v3.6.25")
    assert '<option value="v3.7.23" selected>' in client.get("/ui/nodes/1").text  # patch di minor yang sama dulu
