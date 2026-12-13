from conftest import ADMIN, container, get_config, register, report

WHOAMI = {
    "traefik.enable": "true",
    "traefik.http.routers.whoami.rule": "Host(`whoami.rs.local`)",
    "traefik.http.services.whoami.loadbalancer.server.port": "80",
}


def test_register_requires_enroll_token(client):
    r = client.post("/api/agent/register", json={"name": "vm-x"}, headers={"Authorization": "Bearer salah"})
    assert r.status_code == 401
    assert client.post("/api/agent/report", json={}, headers={"Authorization": "Bearer xyz"}).status_code == 401


def test_full_flow(client):
    token = register(client)
    out = report(client, token, [
        container("whoami", WHOAMI),
        container("nginx", ports=[{"private": 80, "public": 8081, "protocol": "tcp"}], networks={"bridge": "172.17.0.2"}),
        container("stopped", {"control-plane.host": "stop.rs.local"}, state="exited"),
    ])
    assert out["status"] == "approved" and out["config_hash"]

    cfg = get_config(client, token)
    assert cfg["hash"] == out["config_hash"]
    routers = cfg["config"]["http"]["routers"]
    assert set(routers) == {"whoami"}  # container mati tidak masuk config
    assert routers["whoami"]["entryPoints"] == ["websecure"]
    assert cfg["config"]["http"]["services"]["whoami"]["loadBalancer"]["servers"] == [{"url": "http://172.18.0.10:80"}]

    # node & container terdaftar otomatis
    nodes = client.get("/api/nodes", auth=ADMIN).json()
    assert [n["name"] for n in nodes] == ["vm-b"] and nodes[0]["internal_ip"] == "10.0.0.11"
    assert len(client.get("/api/containers", auth=ADMIN).json()) == 3

    # expose container tanpa label lewat server -> pakai port publish di IP host
    r = client.post("/api/routes", auth=ADMIN, json={
        "node_id": nodes[0]["id"], "name": "nginx", "hostnames": ["web.rs.local"], "container_name": "nginx"})
    assert r.status_code == 201, r.text
    cfg2 = get_config(client, token)
    assert cfg2["hash"] != cfg["hash"]
    assert cfg2["config"]["http"]["services"]["nginx"]["loadBalancer"]["servers"] == [{"url": "http://10.0.0.11:8081"}]

    # edit route hasil label di server -> overridden, label tidak menimpa
    routes = {x["name"]: x for x in client.get("/api/routes", auth=ADMIN).json()}
    rid = routes["whoami"]["id"]
    r = client.patch(f"/api/routes/{rid}", auth=ADMIN, json={"hostnames": ["who.rs.local"], "middlewares": ["sec"]})
    assert r.json()["overridden"] is True
    report(client, token, [container("whoami", WHOAMI)])
    cfg3 = get_config(client, token)["config"]["http"]["routers"]
    assert cfg3["whoami"]["rule"] == "Host(`who.rs.local`)" and cfg3["whoami"]["middlewares"] == ["sec"]
    assert "nginx" not in cfg3  # container nginx hilang -> route manual tetap ada tapi tidak aktif

    # reset ke nilai label
    client.post(f"/api/routes/{rid}/reset", auth=ADMIN)
    report(client, token, [container("whoami", WHOAMI)])
    assert get_config(client, token)["config"]["http"]["routers"]["whoami"]["rule"] == "Host(`whoami.rs.local`)"

    # hapus route label = nonaktifkan
    assert client.delete(f"/api/routes/{rid}", auth=ADMIN).json()["result"] == "disabled"
    report(client, token, [container("whoami", WHOAMI)])
    assert "whoami" not in get_config(client, token)["config"].get("http", {}).get("routers", {})


def test_label_route_removed_when_container_gone(client):
    token = register(client)
    report(client, token, [container("whoami", WHOAMI)])
    report(client, token, [])
    assert client.get("/api/routes", auth=ADMIN).json() == []


def test_pending_node_gets_empty_config(client, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "auto_approve", False)
    token = register(client, "vm-new")
    out = report(client, token, [container("whoami", WHOAMI)])
    assert out["status"] == "pending" and out["config_hash"] == ""
    assert get_config(client, token)["config"] == {}
    node = client.get("/api/nodes", auth=ADMIN).json()[0]
    client.patch(f"/api/nodes/{node['id']}", auth=ADMIN, json={"status": "approved"})
    assert "whoami" in get_config(client, token)["config"]["http"]["routers"]


def test_global_middleware_and_reregister(client):
    token = register(client)
    report(client, token, [container("whoami", WHOAMI)])
    client.put("/api/middlewares/sec", auth=ADMIN, json={"config": {"headers": {"stsSeconds": 31536000}}})
    assert get_config(client, token)["config"]["http"]["middlewares"]["sec"]["headers"]["stsSeconds"] == 31536000
    new_token = register(client)  # agent kehilangan token -> daftar ulang, node sama
    assert new_token != token
    assert client.get("/api/agent/config", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert len(client.get("/api/nodes", auth=ADMIN).json()) == 1


def test_ui_pages(client):
    token = register(client)
    report(client, token, [container("whoami", WHOAMI), container("db")])
    assert client.get("/").status_code == 401
    for url in ["/", "/ui/nodes/1", "/ui/routes/1", "/ui/dns", "/ui/audit"]:
        r = client.get(url, auth=ADMIN)
        assert r.status_code == 200, (url, r.text[:300])
    r = client.post("/ui/nodes/1/expose", auth=ADMIN, data={"container_name": "db", "hostnames": "db.rs.local", "port": "5432"},
                    follow_redirects=False)
    assert r.status_code == 303 and "error" not in r.headers["location"]
    r = client.post("/ui/routes/1", auth=ADMIN, follow_redirects=False, data={
        "rule": "Host(`x.rs.local`)", "container_name": "whoami", "scheme": "http", "entrypoints": "websecure",
        "tls": "true", "enabled": "true", "pass_host_header": "true", "dns_internal": "true"})
    assert r.status_code == 303
    assert "x.rs.local" in client.get("/ui/nodes/1", auth=ADMIN).text
