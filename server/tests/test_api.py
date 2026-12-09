from sqlalchemy import select

from cslvpn.models import Member, Network
from cslvpn.service import create_enrollment_token


def _open_network(db, name="API-сеть", cidr="10.210.0.0/24", password="API-PASS-2026"):
    net = db.scalar(select(Network).where(Network.name == name))
    if not net:
        from cslvpn.service import create_network

        net = create_network(db, name=name, cidr=cidr, master_password=password, admin="test")
    return net


PW = "API-PASS-2026"


class TestPublicApi:
    def test_health(self, client):
        r = client.get("/api/v1/health")
        assert r.status_code == 200 and r.json()["status"] == "ok"

    def test_version_lists_protocols(self, client):
        r = client.get("/api/v1/version")
        assert "wireguard" in r.json()["protocols"]

    def test_networks_available_for_dropdown(self, client, db):
        _open_network(db)
        r = client.get("/api/v1/networks")
        assert r.status_code == 200
        labels = [n["name"] for n in r.json()]
        assert "API-сеть" in labels

    def test_hidden_networks_not_listed(self, client, db):
        from cslvpn.service import create_network

        if not db.scalar(select(Network).where(Network.name == "API-скрытая")):
            create_network(db, name="API-скрытая", cidr="10.211.0.0/24",
                           is_hidden=True, admin="test")
        names = [n["name"] for n in client.get("/api/v1/networks").json()]
        assert "API-скрытая" not in names

    def test_enroll_returns_configs(self, client, db):
        net = _open_network(db)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "api-host",
            "device_os": "linux", "device_id": "HWID-API-1", "protocol": "wireguard",
            "master_password": PW,
        })
        assert r.status_code == 200
        body = r.json()
        assert body["vpn_ip"].startswith("10.210.0.")
        assert "wireguard" in body["configs"]
        assert body["agent_token"]

    def test_enroll_hidden_requires_token(self, client, db):
        from cslvpn.service import create_network

        net = db.scalar(select(Network).where(Network.name == "API-скрытая"))
        if not net:
            net = create_network(db, name="API-скрытая", cidr="10.211.0.0/24",
                                 is_hidden=True, admin="test")
        r = client.post("/api/v1/enroll", json={"network_slug": net.slug, "hostname": "x"})
        assert r.status_code in (403, 404)
        r_missing = client.post("/api/v1/enroll", json={"network_slug": net.slug, "hostname": "x"})
        assert r_missing.status_code == 403
        assert "Требуется" in r_missing.json()["detail"] or "пароль" in r_missing.json()["detail"].lower()

        tok = create_enrollment_token(db, net, admin_id=None, ttl_days=5)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "hidden-host", "token": tok.token,
        })
        assert r.status_code == 200

    def test_enroll_invalid_token(self, client, db):
        net = _open_network(db)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "bad", "token": "нет-такого",
        })
        assert r.status_code == 403

    def test_enroll_unknown_network(self, client):
        r = client.post("/api/v1/enroll", json={"network_slug": "nope", "hostname": "x"})
        assert r.status_code == 404

    def test_enroll_idempotent_by_device_id(self, client, db):
        net = _open_network(db)
        payload = {"network_slug": net.slug, "hostname": "idem", "device_id": "HWID-IDEM",
                   "master_password": PW}
        a = client.post("/api/v1/enroll", json=payload).json()
        b = client.post("/api/v1/enroll", json=payload).json()
        assert a["member_id"] == b["member_id"]
        assert a["vpn_ip"] == b["vpn_ip"]

    def test_distinct_device_identity_creates_another_network_member(self, client, db):
        # Isolated test database only. Reusing the machine identity must not be
        # presented as creating a distinct device; a separate identity does.
        net = _open_network(db)
        payload = {"network_slug": net.slug, "hostname": "same-machine",
                   "device_id": "test-distinct-device-one", "master_password": PW}
        first = client.post("/api/v1/enroll", json=payload)
        second = client.post("/api/v1/enroll", json={**payload, "device_id": "test-distinct-device-two"})
        assert first.status_code == second.status_code == 200
        assert first.json()["member_id"] != second.json()["member_id"]
        assert first.json()["vpn_ip"] != second.json()["vpn_ip"]

    def test_heartbeat_and_me(self, client, db):
        net = _open_network(db)
        e = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "hb", "device_id": "HWID-HB",
            "master_password": PW,
        }).json()
        h = {"Authorization": f"Bearer {e['agent_token']}"}
        r = client.post("/api/v1/heartbeat", json={"member_id": e["member_id"], "rx_bytes": 10,
                                                    "tx_bytes": 20}, headers=h)
        assert r.status_code == 200
        me = client.get("/api/v1/me", headers=h).json()
        assert me["status"] == "online"
        assert me["vpn_ip"] == e["vpn_ip"]

    def test_heartbeat_requires_token(self, client):
        assert client.post("/api/v1/heartbeat", json={"member_id": 1}).status_code == 401

    def test_heartbeat_foreign_member_forbidden(self, client, db):
        net = _open_network(db)
        e = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "foreign", "device_id": "HWID-F",
            "master_password": PW,
        }).json()
        h = {"Authorization": f"Bearer {e['agent_token']}"}
        r = client.post("/api/v1/heartbeat", json={"member_id": e["member_id"] + 1000}, headers=h)
        assert r.status_code in (403, 404)

    def test_protocol_switch_updates_configs(self, client, db):
        net = _open_network(db)
        e = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "switch", "device_id": "HWID-SW",
            "master_password": PW,
        }).json()
        h = {"Authorization": f"Bearer {e['agent_token']}"}
        r = client.post("/api/v1/config", json={"member_id": e["member_id"],
                                                "protocol": "softether-sstp"}, headers=h)
        assert r.status_code == 200
        assert r.json()["active"] == "softether-sstp"

    def test_network_request_flow(self, client, db):
        r = client.post("/api/v1/networks/request", json={
            "name": "Заявка-API", "cidr": "10.215.0.0/24", "email": "a@csl.by",
        })
        assert r.status_code == 202
        assert r.json()["status"] == "pending"

    def test_network_request_overlap_rejected(self, client, db):
        net = _open_network(db)
        r = client.post("/api/v1/networks/request", json={
            "name": "Пересечение", "cidr": net.cidr,
        })
        assert r.status_code == 409


class TestAdminApi:
    def test_requires_bearer(self, client):
        assert client.get("/api/admin/overview").status_code == 401

    def test_overview_with_token(self, admin_client, admin_user, db):
        from cslvpn.security import make_api_token

        token = make_api_token(admin_user.username, ttl=600, scope="admin")
        r = admin_client.get("/api/admin/overview", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["members"] >= 0

    def test_members_listing(self, admin_client, admin_user):
        from cslvpn.security import make_api_token

        token = make_api_token(admin_user.username, ttl=600, scope="admin")
        r = admin_client.get("/api/admin/members", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200 and isinstance(r.json(), list)


class TestMasterPasswordApi:
    def _net(self, db):
        return _open_network(db)

    def test_networks_report_password_requirement(self, client, db):
        net = self._net(db)
        item = next(n for n in client.get("/api/v1/networks").json() if n["slug"] == net.slug)
        assert item["requires_password"] is True

    def test_enroll_without_password_denied(self, client, db):
        net = self._net(db)
        r = client.post("/api/v1/enroll", json={"network_slug": net.slug, "hostname": "np"})
        assert r.status_code == 403
        assert "пароль" in r.json()["detail"].lower()

    def test_enroll_with_wrong_password_denied(self, client, db):
        net = self._net(db)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "wp", "master_password": "WRONG-123"})
        assert r.status_code == 403
        assert "Неверный" in r.json()["detail"]

    def test_enroll_with_password_ok(self, client, db):
        net = self._net(db)
        for value in (PW, PW.lower().replace("-", "")):
            r = client.post("/api/v1/enroll", json={
                "network_slug": net.slug, "hostname": "ok-host", "device_id": "HWID-OK",
                "master_password": value})
            assert r.status_code == 200, r.text

    def test_token_works_without_password(self, client, db):
        net = self._net(db)
        from cslvpn.service import create_enrollment_token

        tok = create_enrollment_token(db, net, admin_id=None, ttl_days=3)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "token-host", "token": tok.token})
        assert r.status_code == 200

    def test_all_protocols_in_enroll(self, client, db):
        net = self._net(db)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "six", "device_id": "HWID-SIX",
            "master_password": PW})
        cfg = r.json()["configs"]
        assert set(cfg) == {"wireguard", "wireguard-exit", "softether-sstp",
                            "softether-l2tp", "softether-openvpn", "softether-udp"}
        # Профиль выхода в интернет: тот же туннель, маршрут по умолчанию
        assert "AllowedIPs = 0.0.0.0/0" in cfg["wireguard-exit"]["config"]

    def test_android_platform_returns_provisioning(self, client, db):
        net = self._net(db)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "pixel", "device_os": "android",
            "device_id": "HWID-PIXEL", "platform": "android", "master_password": PW})
        body = r.json()
        assert "android" in body
        android = body["android"]
        assert android["recommended"] == "wireguard"
        assert {"wireguard", "softether-l2tp"} <= set(android["protocols"])
        assert android["wireguard_qr_svg"].startswith("<svg")

    def test_android_provisioning_endpoint(self, client, db):
        net = self._net(db)
        e = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "pixel2", "device_os": "android",
            "device_id": "HWID-PIXEL2", "master_password": PW}).json()
        r = client.get("/api/v1/android/provisioning",
                       headers={"Authorization": f"Bearer {e['agent_token']}"})
        assert r.status_code == 200
        assert "softether-l2tp" in r.json()["protocols"]

    def test_l2tp_profile_has_server_psk(self, client, db):
        from cslvpn.config import settings

        net = self._net(db)
        e = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": "l2tp", "device_id": "HWID-L2TP",
            "master_password": PW}).json()
        cfg = e["configs"]["softether-l2tp"]["config"]
        # В SoftEther один PSK на весь узел, а не на сеть
        assert f"PreSharedKey={settings.l2tp_psk}" in cfg


class TestPeersAndSpeedtest:
    """Список участников сети и тест скорости до сервера (для клиента)."""

    def _enroll(self, client, net, device_id, hostname):
        r = client.post("/api/v1/enroll", json={
            "network_slug": net.slug, "hostname": hostname, "device_id": device_id,
            "master_password": PW,
        })
        assert r.status_code == 200, r.text
        return r.json()

    @staticmethod
    def _auth(enrolled: dict) -> dict:
        return {"Authorization": f"Bearer {enrolled['agent_token']}"}

    def test_peers_lists_own_network(self, client, db):
        net = _open_network(db)
        a = self._enroll(client, net, "HWID-PEER-A", "peer-a")
        b = self._enroll(client, net, "HWID-PEER-B", "peer-b")
        # онлайн считается по свежему heartbeat, а не по факту регистрации
        hb = client.post("/api/v1/heartbeat", json={"member_id": a["member_id"]},
                         headers=self._auth(a))
        assert hb.status_code == 200
        data = client.get("/api/v1/peers", headers=self._auth(a)).json()
        assert data["network"]["slug"] == net.slug
        assert data["self"] == a["member_id"]
        ids = {p["member_id"] for p in data["peers"]}
        assert {a["member_id"], b["member_id"]} <= ids
        me = next(p for p in data["peers"] if p["member_id"] == a["member_id"])
        assert me["is_self"] is True and me["online"] is True
        other = next(p for p in data["peers"] if p["member_id"] == b["member_id"])
        assert other["is_self"] is False and other["vpn_ip"] == b["vpn_ip"]
        assert other["online"] is False

    def test_peers_requires_token(self, client):
        assert client.get("/api/v1/peers").status_code == 401

    def test_peers_of_other_network_hidden(self, client, db):
        """Участник видит только свою сеть: соседняя закрытая сеть ему не видна."""
        from cslvpn.service import create_enrollment_token, create_network

        net1 = _open_network(db)
        net2 = db.scalar(select(Network).where(Network.name == "API-скрытая"))
        if not net2:
            net2 = create_network(db, name="API-скрытая", cidr="10.211.0.0/24",
                                  is_hidden=True, admin="test")
        a = self._enroll(client, net1, "HWID-X1", "x1")
        tok = create_enrollment_token(db, net2, admin_id=None, ttl_days=5)
        r = client.post("/api/v1/enroll", json={
            "network_slug": net2.slug, "hostname": "x2", "device_id": "HWID-X2",
            "token": tok.token,
        })
        assert r.status_code == 200, r.text
        c = r.json()
        ids = {p["member_id"] for p in client.get("/api/v1/peers", headers=self._auth(a)).json()["peers"]}
        assert a["member_id"] in ids
        assert c["member_id"] not in ids

    def test_stale_heartbeat_is_offline(self, client, db):
        from datetime import timedelta

        from cslvpn.models import utcnow

        net = _open_network(db)
        e = self._enroll(client, net, "HWID-STALE", "stale")
        member = db.get(Member, e["member_id"])
        member.last_seen_at = utcnow() - timedelta(seconds=3600)
        db.commit()
        peer = next(p for p in client.get("/api/v1/peers", headers=self._auth(e)).json()["peers"]
                    if p["member_id"] == e["member_id"])
        assert peer["online"] is False

    def test_blocked_member_shown_offline(self, client, db):
        net = _open_network(db)
        viewer = self._enroll(client, net, "HWID-VIEW", "viewer")
        blocked = self._enroll(client, net, "HWID-BLOCK", "blocked")
        member = db.get(Member, blocked["member_id"])
        member.status = "blocked"
        db.commit()
        # заблокированному собственный токен уже не подходит — смотрим глазами соседа
        assert client.get("/api/v1/peers", headers=self._auth(blocked)).status_code == 403
        peer = next(p for p in client.get("/api/v1/peers", headers=self._auth(viewer)).json()["peers"]
                    if p["member_id"] == blocked["member_id"])
        assert peer["online"] is False and peer["blocked"] is True

    def test_speedtest_down(self, client, db):
        net = _open_network(db)
        e = self._enroll(client, net, "HWID-ST-D", "st-down")
        r = client.get("/api/v1/speedtest/down?size=100000", headers=self._auth(e))
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("application/octet-stream")
        assert len(r.content) == 100000

    def test_speedtest_limits(self, client, db):
        net = _open_network(db)
        e = self._enroll(client, net, "HWID-ST-L", "st-limits")
        h = self._auth(e)
        assert client.get("/api/v1/speedtest/down?size=0", headers=h).status_code == 422
        assert client.get("/api/v1/speedtest/down?size=999999999999", headers=h).status_code == 422

    def test_speedtest_up(self, client, db):
        net = _open_network(db)
        e = self._enroll(client, net, "HWID-ST-U", "st-up")
        payload = b"x" * (1024 * 1024)
        r = client.post("/api/v1/speedtest/up", content=payload, headers=self._auth(e))
        assert r.status_code == 200
        body = r.json()
        assert body["bytes"] == len(payload) and body["seconds"] >= 0

    def test_speedtest_requires_token(self, client):
        assert client.get("/api/v1/speedtest/down?size=1024").status_code == 401
        assert client.post("/api/v1/speedtest/up", content=b"x").status_code == 401

    def test_me_and_enroll_report_speedtest_url(self, client, db):
        import ipaddress

        net = _open_network(db)
        e = self._enroll(client, net, "HWID-ST-URL", "st-url")
        assert e["speedtest_url"].startswith("http://")
        host = e["speedtest_url"].split("/")[2].split(":")[0]
        assert host == net.gateway or ipaddress.ip_address(host) in ipaddress.ip_network(net.cidr)
        me = client.get("/api/v1/me", headers=self._auth(e)).json()
        assert me["speedtest_url"] == e["speedtest_url"]
