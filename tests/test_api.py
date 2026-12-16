from conftest import ADMIN, approve_claim, container, get_config, register, report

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
    approve_claim(client)
    assert new_token != token
    assert client.get("/api/agent/config", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert len(client.get("/api/nodes", auth=ADMIN).json()) == 1


def test_ui_pages(client):
    token = register(client)
    report(client, token, [container("whoami", WHOAMI), container("db")])
    for url in ["/", "/ui/nodes", "/ui/nodes/1", "/ui/routes/1", "/ui/dns", "/ui/audit"]:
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


def test_ui_route_state_and_feedback(client):
    token = register(client)
    report(client, token, [container("whoami", WHOAMI, state="exited"), container("db")])
    page = client.get("/ui/nodes/1", auth=ADMIN).text
    assert "Container tidak jalan" in page

    res = report(client, token, [container("whoami", WHOAMI), container("db")])
    assert "Menunggu agent" in client.get("/ui/nodes/1", auth=ADMIN).text
    report(client, token, [container("whoami", WHOAMI), container("db")], applied_hash=res["config_hash"])
    assert "Diterapkan" in client.get("/ui/routes/1", auth=ADMIN).text

    # hanya kode yang dikenal yang menampilkan pesan sukses
    assert "Pengaturan node disimpan." in client.get("/ui/nodes/1?ok=node", auth=ADMIN).text
    assert "palsu" not in client.get("/ui/nodes/1?ok=palsu", auth=ADMIN).text


def test_ui_add_node_hides_token_and_serves_assets(client):
    r = client.get("/ui/add-node", auth=ADMIN)
    assert r.status_code == 200 and "enroll-123" not in r.text
    for f in ("app.css", "app.js"):
        assert client.get(f"/static/{f}").status_code == 200


def test_node_internal_ip_select(client):
    token = register(client)
    report(client, token, [])
    assert '<input type="text" id="ipi"' in client.get("/ui/nodes/1", auth=ADMIN).text  # agent lama

    host = {"ips": [{"iface": "eth0", "ip": "10.0.0.11"}, {"iface": "eth1", "ip": "10.9.0.11"}]}
    report(client, token, [], host=host)
    page = client.get("/ui/nodes/1", auth=ADMIN).text
    assert '<select id="ipi"' in page and "10.9.0.11 (eth1)" in page and "Otomatis (10.0.0.11)" in page

    client.post("/ui/nodes/1", auth=ADMIN, data={"status": "approved", "internal_ip_override": "10.9.0.11"})
    assert '<option value="10.9.0.11" selected>' in client.get("/ui/nodes/1", auth=ADMIN).text

    # IP tersimpan yang tidak dilaporkan tetap terpilih, supaya tidak hilang saat form disimpan
    client.post("/ui/nodes/1", auth=ADMIN, data={"status": "approved", "internal_ip_override": "203.0.113.9"})
    assert '<option value="203.0.113.9" selected>' in client.get("/ui/nodes/1", auth=ADMIN).text


def test_hostname_links(client):
    from app.models import Route
    from app.web.routes import host_url

    token = register(client)
    report(client, token, [container("whoami", {"control-plane.host": "whoami.rs.local"}, ports=[{"private": 80}])])
    for url in ["/ui/nodes/1", "/ui/routes/1"]:
        assert '<a href="https://whoami.rs.local" target="_blank"' in client.get(url, auth=ADMIN).text
    assert host_url(Route(target_url="http://x", rule="Host(`a.b`)", tls=False), "a.b") == "http://a.b"
    assert host_url(Route(target_url="http://x", rule="Host(`a.b`) && PathPrefix(`/api`)", tls=True), "a.b") == "https://a.b/api"
    assert host_url(Route(target_url="http://x", rule="Host(`a.b`) && !PathPrefix(`/api`)", tls=True), "a.b") == "https://a.b"
    assert host_url(Route(target_url="http://x", rule="", tls=True), "evil/@x") == ""


def test_host_url_uses_node_port():
    from app.models import Node, Route
    from app.web.routes import host_url

    def url(info, tls=True):
        return host_url(Route(target_url="http://x", rule="Host(`a.b`) && PathPrefix(`/x`)", tls=tls, node=Node(host_info=info)), "a.b")

    ports = {"http_port": 8080, "https_port": 8443}
    assert url(ports) == "https://a.b:8443/x" and url(ports, tls=False) == "http://a.b:8080/x"
    assert url({"http_port": 8080, "https_port": 443}) == "https://a.b/x"
    for bad in (None, "8443", "@evil.com", True, 0, 70000):  # agent lama, atau isi laporan yang aneh
        assert url({"https_port": bad}) == "https://a.b/x"


def test_skip_tls_verify_only_for_chosen_https_route(client):
    token = register(client)
    assert 'name="skip_tls_verify" value="true" checked' in client.get("/ui/nodes/1", auth=ADMIN).text
    for name, url, skip in (("pve", "https://10.0.0.9:8006", "true"), ("nas", "https://10.0.0.8", ""),
                            ("web", "http://10.0.0.7", "true")):
        r = client.post("/ui/nodes/1/routes", auth=ADMIN, follow_redirects=False, data={
            "name": name, "hostnames": f"{name}.rs.local", "target_url": url, **({"skip_tls_verify": skip} if skip else {})})
        assert "error" not in r.headers["location"]
    http = get_config(client, token)["config"]["http"]
    assert {n for n, s in http["services"].items() if "serversTransport" in s["loadBalancer"]} == {"pve"}
    transport = http["services"]["pve"]["loadBalancer"]["serversTransport"]
    assert http["serversTransports"] == {transport: {"insecureSkipVerify": True}}

    pve = next(r for r in client.get("/api/routes", auth=ADMIN).json() if r["name"] == "pve")
    client.post(f"/ui/routes/{pve['id']}", auth=ADMIN, data={
        "rule": pve["rule"], "target_url": pve["target_url"], "enabled": "true"})
    assert "serversTransports" not in get_config(client, token)["config"]["http"]
