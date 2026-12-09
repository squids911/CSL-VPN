"""Узлы выхода в интернет: каталог для клиента и профиль WireGuard 0.0.0.0/0."""
from sqlalchemy import select

from cslvpn.models import ExitNode, Member, Network
from cslvpn.service import client_bundle, create_member, create_network


def _net(db):
    net = db.scalar(select(Network).where(Network.name == "EXIT-сеть"))
    if not net:
        net = create_network(db, name="EXIT-сеть", cidr="10.242.0.0/24",
                             master_password="EXIT-PASS-2026", admin="test")
    return net


def _node(db, **kwargs):
    node = db.scalar(select(ExitNode).where(ExitNode.name == kwargs.get("name", "Узел Минск")))
    if not node:
        data = dict(name="Узел Минск", public_host="v.csl.by", port=51900, enabled=True,
                    allow_internet=True, description="основной выход")
        data.update(kwargs)
        node = ExitNode(**data)
        db.add(node)
        db.commit()
    return node


def test_exit_profile_has_default_route(db):
    net = _net(db)
    member, secrets = create_member(db, network=net, hostname="exit-host", admin="test")
    bundle = client_bundle(db, member, secrets)
    exit_cfg = bundle["configs"]["wireguard-exit"]
    assert exit_cfg["kind"] == "exit"
    assert "AllowedIPs = 0.0.0.0/0" in exit_cfg["config"]
    # Сетевой профиль остаётся split tunnel: только подсеть сети
    assert "0.0.0.0/0" not in bundle["configs"]["wireguard"]["config"]


def test_exit_nodes_endpoint_lists_enabled_nodes(client, db):
    net = _net(db)
    node = _node(db)
    r = client.post("/api/v1/enroll", json={
        "network_slug": net.slug, "hostname": "exit-api", "device_id": "HWID-EXIT-1",
        "master_password": "EXIT-PASS-2026"})
    assert r.status_code == 200, r.text
    token = r.json()["agent_token"]
    got = client.get("/api/v1/exit-nodes", headers={"Authorization": f"Bearer {token}"})
    assert got.status_code == 200
    names = [n["name"] for n in got.json()]
    assert node.name in names
    item = next(n for n in got.json() if n["name"] == node.name)
    assert item["host"] and item["port"] == 51900


def test_exit_nodes_endpoint_hides_disabled(client, db):
    net = _net(db)
    node = _node(db)
    node.enabled = False
    db.commit()
    try:
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "exit-off", "device_id": "HWID-EXIT-2",
            "master_password": "EXIT-PASS-2026"})
        token = r.json()["agent_token"]
        got = client.get("/api/v1/exit-nodes", headers={"Authorization": f"Bearer {token}"})
        assert all(n["name"] != node.name for n in got.json())
    finally:
        node.enabled = True
        db.commit()


def test_exit_nodes_requires_token(client):
    assert client.get("/api/v1/exit-nodes").status_code == 401


def test_exit_nat_works_without_exit_node_rows(db):
    """Выход в интернет — функция продукта, а не запись в БД.

    NAT для профиля wireguard-exit должен настраиваться сразу после создания
    сети; запись ExitNode нужна только для ограничений/каталога.
    """
    from cslvpn.sync_wireguard import exit_node_segments

    net = _net(db)
    for node in db.scalars(select(ExitNode)):
        db.delete(node)
    db.commit()
    assert net.cidr in exit_node_segments(db)


def test_exit_nat_respects_node_switch_off(db):
    from cslvpn.sync_wireguard import exit_node_segments

    net = _net(db)
    for node in db.scalars(select(ExitNode)):
        db.delete(node)
    db.commit()
    db.add(ExitNode(name="Выключенный", public_host="v.csl.by", port=51900,
                    enabled=True, allow_internet=False))
    db.commit()
    assert net.cidr not in exit_node_segments(db)


def test_exit_nodes_default_to_server_without_rows(client, db):
    """Даже без записей ExitNode клиент получает узел — сам сервер."""
    net = _net(db)
    for node in db.scalars(select(ExitNode)):
        db.delete(node)
    db.commit()
    r = client.post("/api/v1/enroll", json={
        "network_slug": net.slug, "hostname": "exit-default", "device_id": "HWID-EXIT-DEF",
        "master_password": "EXIT-PASS-2026"})
    assert r.status_code == 200, r.text
    token = r.json()["agent_token"]
    got = client.get("/api/v1/exit-nodes", headers={"Authorization": f"Bearer {token}"})
    assert got.status_code == 200
    items = got.json()
    assert len(items) == 1
    assert items[0]["port"] == 51820 + net.id
    assert items[0]["host"]


def test_exit_profile_has_transport_and_port(client, db):
    """Профиль выхода должен нести порт сети: иначе клиент покажет пустое поле."""
    net = _net(db)
    r = client.post("/api/v1/enroll", json={
        "network_slug": net.slug, "hostname": "exit-info", "device_id": "HWID-EXIT-INFO",
        "master_password": "EXIT-PASS-2026"})
    info = r.json()["protocol_info"]
    assert info["wireguard-exit"]["port"] == info["wireguard"]["port"] == 51820 + net.id
    assert info["wireguard-exit"]["transport"] == "UDP"
    assert "узел" in info["wireguard-exit"]["label"]
