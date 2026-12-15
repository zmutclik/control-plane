import time

from app.labels import hosts_from_rule, parse_labels


def test_hosts_from_rule():
    assert hosts_from_rule("Host(`a.rs.local`) || Host(`B.rs.local`, `c.rs.local`) && PathPrefix(`/x`)") == [
        "a.rs.local", "b.rs.local", "c.rs.local"]
    assert hosts_from_rule("PathPrefix(`/api`)") == []


def test_traefik_labels():
    labels = {
        "traefik.enable": "true",
        "traefik.http.routers.whoami.rule": "Host(`whoami.rs.local`)",
        "traefik.http.routers.whoami.entrypoints": "websecure",
        "traefik.http.routers.whoami.middlewares": "auth@docker,global-headers@file",
        "traefik.http.routers.whoami.tls.certresolver": "letsencrypt",
        "traefik.http.services.whoami.loadbalancer.server.port": "8080",
        "traefik.http.middlewares.auth.basicAuth.users": "u:hash1,v:hash2",
        "control-plane.dns.public": "true",
    }
    res = parse_labels("whoami", labels, [], ["websecure"])
    (r,) = res.routes
    assert r.rule == "Host(`whoami.rs.local`)"
    assert r.middlewares == ["auth", "global-headers@file"]
    assert r.tls and r.cert_resolver == "letsencrypt"
    assert r.container_port == 8080
    assert r.dns_public and not r.dns_internal  # Pi-hole hanya bila diminta lewat label
    assert res.middlewares == {"auth": {"basicAuth": {"users": ["u:hash1", "v:hash2"]}}}


def test_disabled_without_enable():
    assert parse_labels("x", {"traefik.http.routers.x.rule": "Host(`x`)"}).routes == []


def test_shortcut_label_and_default_port():
    res = parse_labels("simrs", {"control-plane.host": "simrs.rs.local, simrs2.rs.local"},
                       [{"private": 3000, "public": None, "protocol": "tcp"}], ["websecure"])
    (r,) = res.routes
    assert r.name == "simrs"
    assert r.rule == "Host(`simrs.rs.local`) || Host(`simrs2.rs.local`)"
    assert r.container_port == 3000 and r.tls


def test_web_entrypoint_no_tls():
    res = parse_labels("a", {"traefik.enable": "true", "traefik.http.routers.a.rule": "Host(`a`)",
                             "traefik.http.routers.a.entrypoints": "web"}, [], ["websecure"])
    assert res.routes[0].tls is False


def test_unclosed_hosts_stay_fast():
    start = time.perf_counter()
    assert hosts_from_rule("Host(" * 32_000) == []  # 160 KB, dulu belasan detik
    assert len(hosts_from_rule("Host(" + ",".join(f"`h{i}.rs.local`" for i in range(20_000)) + ")")) == 20_000
    assert time.perf_counter() - start < 1


def test_too_deep_label_is_skipped():
    key = "traefik.http.middlewares.m."
    res = parse_labels("web", {"traefik.enable": "true", key + "a." * 15 + "b": "1", key + "c." * 16 + "d": "1"})
    assert list(res.middlewares["m"]) == ["a"]
