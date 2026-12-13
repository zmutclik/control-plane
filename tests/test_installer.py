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
