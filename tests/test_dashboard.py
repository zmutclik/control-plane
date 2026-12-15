from datetime import timedelta

from conftest import container, register, report

from app.models import Node, utcnow


def test_dashboard_collects_problems_from_every_menu(client, db):
    token = register(client)
    report(client, token, [container("app", {"control-plane.host": "app.rs.local"}, state="exited")])
    page = client.get("/").text
    assert "Perlu perhatian" in page
    assert "Container tidak jalan" in page and 'href="/ui/routes/1"' in page
    assert "Agent tidak melapor" not in page

    node = db.get(Node, 1)
    node.last_seen = utcnow() - timedelta(hours=2)
    db.commit()
    page = client.get("/").text
    assert "Agent tidak melapor" in page and "0<small> dari 1 online" in page


def test_dashboard_all_good(client):
    page = client.get("/").text
    assert "Semua baik" in page and "Belum ada" in page


def test_node_list_moved_and_free_of_alerts(client):
    old = register(client, "vm-b")
    report(client, old, [container("app")])
    client.post("/api/agent/register", json={"name": "vm-b"}, headers={"Authorization": "Bearer enroll-123"})
    assert "Agent lain mendaftar" in client.get("/").text
    nodes = client.get("/ui/nodes").text
    assert "vm-b" in nodes and "Agent lain mendaftar" not in nodes
    r = client.post("/ui/nodes/1/delete", follow_redirects=False)
    assert r.headers["location"] == "/ui/nodes?ok=node-deleted"
