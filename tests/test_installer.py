import io
import subprocess
import tarfile

ENROLL = {"Authorization": "Bearer enroll-123"}


def test_install_script_is_public_without_secret(anon):
    r = anon.get("/install.sh")
    assert r.status_code == 200 and "__SERVER_URL__" not in r.text and "enroll-123" not in r.text
    assert 'SERVER_URL="${CP_SERVER_URL:-http://testserver}"' in r.text
    assert subprocess.run(["sh", "-n"], input=r.text, text=True).returncode == 0
    assert ":-https://testserver}" in anon.get("/install.sh", headers={"X-Forwarded-Proto": "https"}).text


def test_install_script_rejects_shell_in_host_header(anon):
    for host in ("x$(id)", "x;id", 'x"', "x`id`"):
        # Starlette versi baru mengabaikan Host yang tidak valid, versi lama meneruskannya dan kita tolak
        r = anon.get("/install.sh", headers={"Host": host})
        assert r.status_code == 400 or f"http://{host}" not in r.text, host


def test_bundle_needs_enroll_token(anon):
    assert anon.get("/install/node.tar.gz").status_code == 401
    r = anon.get("/install/node.tar.gz", headers=ENROLL)
    names = tarfile.open(fileobj=io.BytesIO(r.content)).getnames()
    assert {"agent/Dockerfile", "agent/requirements.txt", "agent/cp_agent/main.py",
            "deploy/node/docker-compose.yml"} <= set(names)
    assert not [n for n in names if "__pycache__" in n or ".env" in n]


def test_add_node_page_shows_command(client):
    assert "curl -fsSL http://testserver/install.sh | sudo sh" in client.get("/ui/add-node").text


def check_port(anon, port, ss="", pid="0"):
    """Jalankan check_port dari skrip dengan ss dan docker tiruan."""
    script = anon.get("/install.sh").text.rsplit("\nmain\n", 1)[0]
    script += f"""
ss() {{ printf '%s' '{ss}'; }}
docker() {{ echo {pid}; }}
check_port CP_HTTP_PORT '{port}' 8080
"""
    return subprocess.run(["sh"], input=script, text=True, capture_output=True)


def test_install_port_check(anon):
    for bad in ("", "0", "080", "abc", "80;id", "65536", "999999999999999999999"):
        assert check_port(anon, bad).returncode == 1, bad
    assert check_port(anon, "8080").returncode == 0

    line = 'LISTEN 0 511 *:80 *:* users:(("nginx",pid=123,fd=6))'
    r = check_port(anon, "80", ss=line, pid="12")
    assert r.returncode == 1 and "nginx" in r.stderr and "sudo CP_HTTP_PORT=8080 sh" in r.stderr
    assert check_port(anon, "80", ss=line, pid="123").returncode == 0  # dipegang cp-traefik sendiri
