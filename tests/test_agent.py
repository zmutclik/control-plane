"""Agent end-to-end terhadap server (in-process) dengan Docker tiruan."""
from app.main import app  # noqa: F401
from conftest import ADMIN
from cp_agent import collector
from cp_agent.collector import container_to_dict
from cp_agent.main import Agent, AgentConfig

ATTRS = {
    "Id": "abcdef1234567890", "Name": "/whoami",
    "Config": {"Image": "traefik/whoami", "Labels": {"control-plane.host": "whoami.rs.local"},
               "ExposedPorts": {"80/tcp": {}}},
    "State": {"Status": "running"},
    "HostConfig": {"NetworkMode": "proxy", "PortBindings": {}},
    "NetworkSettings": {"Ports": {"80/tcp": None}, "Networks": {"proxy": {"IPAddress": "172.20.0.3"}}},
}


class FakeContainer:
    def __init__(self, attrs):
        self.attrs = attrs


class FakeDocker:
    def __init__(self, items):
        self.items = items

    class _C:
        def __init__(self, outer):
            self.outer = outer

        def list(self, all=False):
            return [FakeContainer(a) for a in self.outer.items]

    @property
    def containers(self):
        return self._C(self)

    def info(self):
        return {"OperatingSystem": "Ubuntu 24.04", "ServerVersion": "27.0", "NCPU": 4, "MemTotal": 8 * 1024**3}


def test_collector_ports():
    d = container_to_dict({**ATTRS, "NetworkSettings": {
        "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}]},
        "Networks": {}}})
    assert d["ports"] == [{"private": 80, "public": 8080, "protocol": "tcp"}]
    assert d["name"] == "whoami"


def test_agent_registers_reports_and_writes_traefik_file(client, tmp_path):
    cfg = AgentConfig(server_url="http://testserver", enroll_token="enroll-123", node_name="vm-c",
                      internal_ip="10.0.0.12", http_port=8080, traefik_file=tmp_path / "dyn" / "cp.yml", state_dir=tmp_path / "state")
    agent = Agent(cfg, docker_client=FakeDocker([ATTRS]), http=client)

    agent.sync_once()
    text = cfg.traefik_file.read_text()
    assert "whoami.rs.local" in text and "http://172.20.0.3:80" in text
    assert cfg.traefik_file.stat().st_mode & 0o777 == 0o600  # bisa memuat private key
    assert (cfg.state_dir / "node-token").stat().st_mode & 0o777 == 0o600

    agent.sync_once()  # lapor applied hash
    node = client.get("/api/nodes", auth=ADMIN).json()[0]
    assert node["name"] == "vm-c" and node["host_info"]["os"] == "Ubuntu 24.04"
    assert node["host_info"]["http_port"] == 8080 and node["host_info"]["https_port"] == 443
    assert node["config_hash"] == node["config_applied_hash"]

    # admin edit di server -> agent menerima perubahan
    rid = client.get("/api/routes", auth=ADMIN).json()[0]["id"]
    client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"hostnames": ["baru.rs.local"]})
    agent.sync_once()
    assert "baru.rs.local" in cfg.traefik_file.read_text()

    # file config hilang (volume diganti) -> ditulis ulang walau hash sama
    cfg.traefik_file.unlink()
    agent.sync_once()
    assert "baru.rs.local" in cfg.traefik_file.read_text()

    # node dihapus di server -> agent otomatis daftar ulang
    client.delete(f"/api/nodes/{node['id']}", auth=ADMIN)
    agent.sync_once()
    assert [n["name"] for n in client.get("/api/nodes", auth=ADMIN).json()] == ["vm-c"]


def test_long_poll_wait(client):
    from conftest import register, report, container
    token = register(client)
    h = report(client, token, [container("a", {"control-plane.host": "a.rs.local"})])["config_hash"]
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/agent/wait", params={"hash": "lama", "timeout": 1}, headers=auth).json() == {"changed": True, "hash": h}
    assert client.get("/api/agent/wait", params={"hash": h, "timeout": 1}, headers=auth).json()["changed"] is False


def test_node_without_routes_converges(client, tmp_path):
    """Node tanpa route: setelah sekali apply, agent tidak boleh terus-menerus mengambil config."""
    cfg = AgentConfig(server_url="http://testserver", enroll_token="enroll-123", node_name="kosong",
                      internal_ip="10.0.0.13", traefik_file=tmp_path / "cp.yml", state_dir=tmp_path / "st")
    agent = Agent(cfg, docker_client=FakeDocker([]), http=client)
    agent.sync_once()
    agent.wake.clear()
    agent.sync_once()
    assert not agent.wake.is_set()
    applied = (cfg.state_dir / "applied-hash").read_text()
    auth = {"Authorization": f"Bearer {agent.token()}"}
    assert client.get("/api/agent/wait", params={"hash": applied, "timeout": 1}, headers=auth).json()["changed"] is False


def test_host_ips_skips_loopback_and_docker(monkeypatch):
    monkeypatch.setattr(collector, "_ipv4_interfaces", lambda: [
        ("lo", "127.0.0.1"), ("eth0", "10.0.0.11"), ("eth0", "10.0.0.12"), ("docker0", "172.17.0.1"),
        ("br-13c677818fd3", "172.23.0.1"), ("br-lan", "192.168.1.2")])
    assert [(i["iface"], i["ip"]) for i in collector.host_ips()] == [
        ("eth0", "10.0.0.11"), ("eth0", "10.0.0.12"), ("br-lan", "192.168.1.2")]


def test_ipv4_interfaces_reads_kernel():
    assert ("lo", "127.0.0.1") in collector._ipv4_interfaces()
