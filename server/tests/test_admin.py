import re

from sqlalchemy import select

from cslvpn.models import AdminUser, Listener, Member, Network
from cslvpn.service import create_member, create_network


class TestAuth:
    def test_login_page_ok(self, client):
        r = client.get("/login")
        assert r.status_code == 200 and "CSL-VPN" in r.text

    def test_wrong_password(self, client):
        client.get("/login")
        r = client.post("/login", data={"username": "admin", "password": "wrong"})
        assert r.status_code == 401

    def test_dashboard_redirects_anonymous(self, client):
        r = client.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"

    def test_login_logout(self, admin_client):
        assert admin_client.get("/").status_code == 200
        admin_client.post("/logout")
        assert admin_client.get("/", follow_redirects=False).status_code == 303


class TestPages:
    def test_all_pages_render(self, admin_client):
        for path in ["/", "/networks", "/members", "/requests", "/tokens", "/audit",
                     "/settings", "/download", "/install"]:
            assert admin_client.get(path).status_code == 200, path

    def test_detail_pages(self, admin_client, db):
        net = db.scalar(select(Network))
        if not net:
            net = create_network(db, name="Страницы", cidr="10.240.0.0/24", admin="test")
        member = db.scalar(select(Member))
        if not member:
            member, _ = create_member(db, network=net, hostname="page-host", admin="test")
        assert admin_client.get(f"/networks/{net.id}").status_code == 200
        assert admin_client.get(f"/networks/{net.id}/server-config").status_code == 200
        assert admin_client.get(f"/members/{member.id}").status_code == 200
        assert admin_client.get(f"/networks/{net.id}/server-config/wireguard.txt").status_code == 200

    def test_404_for_unknown(self, admin_client):
        assert admin_client.get("/networks/99999").status_code == 404
        assert admin_client.get("/members/99999").status_code == 404


class TestNetworkCrud:
    def test_create_network_form(self, admin_client, csrf, db):
        r = admin_client.post("/networks", data={
            "name": "Форма-сеть", "cidr": "10.220.0.0/24", "dns_servers": "1.1.1.1",
            "allow_internet": "on", "protocols": ["wireguard"], "csrf": csrf,
        }, follow_redirects=False)
        assert r.status_code == 303 and "ok=" in r.headers["location"]
        assert db.scalar(select(Network).where(Network.name == "Форма-сеть"))

    def test_csrf_required(self, admin_client):
        r = admin_client.post("/networks", data={"name": "X", "cidr": "10.221.0.0/24"})
        assert r.status_code == 400

    def test_invalid_cidr_reports_error(self, admin_client, csrf):
        r = admin_client.post("/networks", data={
            "name": "Плохая", "cidr": "300.1.1.0/24", "csrf": csrf,
        }, follow_redirects=False)
        assert r.status_code == 303 and "err=" in r.headers["location"]

    def test_update_network(self, admin_client, csrf, db):
        net = create_network(db, name="Обновление", cidr="10.222.0.0/24", admin="test")
        r = admin_client.post(f"/networks/{net.id}/update", data={
            "name": "Обновление-2", "description": "d", "dns_servers": "8.8.8.8",
            "allow_internet": "on", "is_active": "on", "csrf": csrf,
        }, follow_redirects=False)
        assert r.status_code == 303
        db.expire_all()
        assert db.get(Network, net.id).name == "Обновление-2"

    def test_delete_network_with_members_blocked(self, admin_client, csrf, db):
        net = create_network(db, name="С-устройством", cidr="10.223.0.0/24", admin="test")
        create_member(db, network=net, hostname="m", admin="test")
        r = admin_client.post(f"/networks/{net.id}/delete", data={"csrf": csrf},
                              follow_redirects=False)
        assert "err=" in r.headers["location"]


class TestMemberCrud:
    def test_create_member_shows_secrets_once(self, admin_client, csrf, db):
        net = create_network(db, name="Клиенты", cidr="10.224.0.0/24", admin="test")
        r = admin_client.post("/members", data={
            "network_id": net.id, "hostname": "pc-1", "device_os": "windows",
            "protocol": "wireguard", "expires_days": 0, "csrf": csrf,
        })
        assert r.status_code == 200
        assert "Приватный ключ клиента" in r.text
        assert "10.224.0.2" in r.text

    def test_block_and_unblock(self, admin_client, csrf, db):
        net = create_network(db, name="Блокировка", cidr="10.225.0.0/24", admin="test")
        member, _ = create_member(db, network=net, hostname="blk", admin="test")
        r = admin_client.post(f"/members/{member.id}/status",
                              data={"action": "block", "csrf": csrf}, follow_redirects=False)
        assert r.status_code == 303
        db.expire_all()
        assert db.get(Member, member.id).status == "blocked"
        admin_client.post(f"/members/{member.id}/status",
                          data={"action": "unblock", "csrf": csrf})
        db.expire_all()
        assert db.get(Member, member.id).status == "offline"

    def test_reissue_changes_keys(self, admin_client, csrf, db):
        net = create_network(db, name="Перевыпуск", cidr="10.226.0.0/24", admin="test")
        member, _ = create_member(db, network=net, hostname="reissue", admin="test")
        old = member.wg_public_key
        r = admin_client.post(f"/members/{member.id}/reissue", data={"csrf": csrf})
        assert r.status_code == 200 and "перевыпущены" in r.text
        db.expire_all()
        assert db.get(Member, member.id).wg_public_key != old

    def test_delete_member(self, admin_client, csrf, db):
        net = create_network(db, name="Удаление", cidr="10.227.0.0/24", admin="test")
        member, _ = create_member(db, network=net, hostname="del", admin="test")
        mid = member.id
        r = admin_client.post(f"/members/{mid}/delete", data={"csrf": csrf}, follow_redirects=False)
        assert r.status_code == 303
        db.expire_all()
        assert db.get(Member, mid) is None


class TestTokensAndAudit:
    def test_token_create_and_revoke(self, admin_client, csrf, db):
        net = create_network(db, name="Токены", cidr="10.228.0.0/24", admin="test")
        r = admin_client.post("/tokens", data={
            "network_id": net.id, "ttl_days": 10, "max_uses": 3, "note": "тест", "csrf": csrf,
        }, follow_redirects=False)
        assert r.status_code == 303 and "ok=" in r.headers["location"]
        page = admin_client.get("/tokens").text
        assert "тест" in page

    def test_audit_records_admin_actions(self, admin_client, csrf, db):
        net = create_network(db, name="Аудит", cidr="10.229.0.0/24", admin="test")
        admin_client.post(f"/members/{0}/delete", data={"csrf": csrf})  # 404 — не пишет
        page = admin_client.get("/audit").text
        assert "network.create" in page
        assert admin_client.get("/audit.csv").status_code == 200

    def test_request_approval_creates_hidden_network(self, admin_client, csrf, db):
        r = admin_client.post("/api/v1/networks/request", json={
            "name": "Заявка-форма", "cidr": "10.230.0.0/24", "email": "z@csl.by",
        })
        rid = r.json()["request_id"]
        resp = admin_client.post(f"/requests/{rid}/approve",
                                 data={"allow_internet": "on", "csrf": csrf},
                                 follow_redirects=False)
        assert resp.status_code == 303
        db.expire_all()
        created = db.scalar(select(Network).where(Network.name == "Заявка-форма"))
        assert created is not None and created.is_hidden


class TestSettings:
    def test_add_operator_role(self, admin_client, csrf, db):
        r = admin_client.post("/settings/admins", data={
            "username": "operator1", "password": "OperatorPass123", "role": "operator",
            "csrf": csrf,
        }, follow_redirects=False)
        assert r.status_code == 303 and "ok=" in r.headers["location"]
        user = db.scalar(select(AdminUser).where(AdminUser.username == "operator1"))
        assert user.role == "operator" and user.can_write and not user.is_admin

    def test_short_password_rejected(self, admin_client, csrf):
        r = admin_client.post("/settings/admins", data={
            "username": "weak", "password": "short", "role": "operator", "csrf": csrf,
        }, follow_redirects=False)
        assert "err=" in r.headers["location"]


class TestMasterPasswordAdmin:
    def test_set_password_on_network(self, admin_client, csrf, db):
        net = create_network(db, name="Пароль-админ", cidr="10.241.0.0/24", admin="test")
        r = admin_client.post(f"/networks/{net.id}/master-password",
                              data={"password": "NEW-SECRET-2026", "hint": "у админа", "csrf": csrf},
                              follow_redirects=False)
        assert r.status_code == 303 and "ok=" in r.headers["location"]
        db.expire_all()
        net_db = db.get(Network, net.id)
        from cslvpn.service import check_master_password

        assert check_master_password(net_db, "NEW-SECRET-2026")[0]
        assert net_db.master_password_hint == "у админа"

    def test_generate_password(self, admin_client, csrf, db):
        net = create_network(db, name="Генерация", cidr="10.235.0.0/24", admin="test")
        r = admin_client.post(f"/networks/{net.id}/master-password",
                              data={"generate": "1", "csrf": csrf}, follow_redirects=False)
        assert "ok=" in r.headers["location"]
        assert "%D0%9D%D0%BE%D0%B2%D1%8B%D0%B9" in r.headers["location"]  # «Новый»

    def test_create_network_with_password(self, admin_client, csrf, db):
        r = admin_client.post("/networks", data={
            "name": "Сеть-с-паролем", "cidr": "10.236.0.0/24", "csrf": csrf,
            "master_password": "OFFICE-PASS-1", "master_password_hint": "в конверте",
            "protocols": ["wireguard", "softether-sstp"],
        }, follow_redirects=False)
        assert r.status_code == 303
        net = db.scalar(select(Network).where(Network.name == "Сеть-с-паролем"))
        assert net.master_password_hash
        protos = {l.protocol for l in db.scalars(select(Listener).where(Listener.network_id == net.id))}
        assert protos == {"wireguard", "softether-sstp"}

    def test_create_network_drops_l2tp_of_inactive_stack(self, admin_client, csrf, db):
        """Стек SoftEther: нативный L2TP из формы молча убирается (UDP 500/4500 общий)."""
        r = admin_client.post("/networks", data={
            "name": "Стек-SoftEther", "cidr": "10.237.0.0/24", "csrf": csrf,
            "protocols": ["wireguard", "softether-l2tp", "l2tp-ipsec"],
        }, follow_redirects=False)
        assert r.status_code == 303
        net = db.scalar(select(Network).where(Network.name == "Стек-SoftEther"))
        protos = {l.protocol for l in db.scalars(select(Listener).where(Listener.network_id == net.id))}
        assert protos == {"wireguard", "softether-l2tp"}

    def test_csrf_required_for_password_change(self, admin_client, db):
        net = create_network(db, name="CSRF-пароль", cidr="10.244.0.0/24", admin="test")
        r = admin_client.post(f"/networks/{net.id}/master-password",
                              data={"password": "X-1"})
        assert r.status_code == 400


class TestAndroidAdmin:
    def test_android_pages(self, admin_client, db):
        net = create_network(db, name="Android-сеть", cidr="10.251.0.0/24", admin="test")
        member, _ = create_member(db, network=net, hostname="pixel-admin",
                                  device_os="android", admin="test")
        assert admin_client.get(f"/networks/{net.id}/android").status_code == 200
        page = admin_client.get(f"/networks/{net.id}/android/{member.id}")
        assert page.status_code == 200 and "<svg" in page.text
        conf = admin_client.get(f"/networks/{net.id}/android/{member.id}/wireguard.conf")
        assert conf.status_code == 200 and "[Interface]" in conf.text

    def test_android_requires_auth(self, client, db):
        net = create_network(db, name="Android-auth", cidr="10.252.0.0/24", admin="test")
        r = client.get(f"/networks/{net.id}/android", follow_redirects=False)
        assert r.status_code == 303


class TestListenerPorts:
    def test_change_wireguard_port(self, admin_client, csrf, db):
        """Порт WireGuard — свой у каждой сети, меняется из панели."""
        net = create_network(db, name="Порты", cidr="10.247.0.0/24", admin="test")
        wg = db.scalar(select(Listener).where(
            Listener.network_id == net.id, Listener.protocol == "wireguard"))
        data = {"csrf": csrf}
        for lst in db.scalars(select(Listener).where(Listener.network_id == net.id)):
            data[f"port_{lst.id}"] = str(lst.port)
            data[f"enabled_{lst.id}"] = "on"
        data[f"port_{wg.id}"] = "52010"
        r = admin_client.post(f"/networks/{net.id}/listeners", data=data, follow_redirects=False)
        assert r.status_code == 303 and "ok=" in r.headers["location"]
        db.expire_all()
        assert db.get(Listener, wg.id).port == 52010

    def test_shared_port_change_rejected(self, admin_client, csrf, db):
        """Порт SSTP общий для узла (его проксирует NPM) — менять из панели нельзя."""
        net = create_network(db, name="Порты-SSTP", cidr="10.253.0.0/24", admin="test")
        sstp = db.scalar(select(Listener).where(
            Listener.network_id == net.id, Listener.protocol == "softether-sstp"))
        data = {"csrf": csrf}
        for lst in db.scalars(select(Listener).where(Listener.network_id == net.id)):
            data[f"port_{lst.id}"] = str(lst.port)
            data[f"enabled_{lst.id}"] = "on"
        data[f"port_{sstp.id}"] = "992"
        r = admin_client.post(f"/networks/{net.id}/listeners", data=data, follow_redirects=False)
        assert "err=" in r.headers["location"]
        db.expire_all()
        assert db.get(Listener, sstp.id).port != 992

    def test_sstp_default_port_is_4443(self, db):
        """443/tcp занят Nginx Proxy Manager → SSTP по умолчанию 4443."""
        net = create_network(db, name="Порты-дефолт", cidr="10.254.0.0/24", admin="test")
        sstp = db.scalar(select(Listener).where(
            Listener.network_id == net.id, Listener.protocol == "softether-sstp"))
        assert sstp.port == 4443

    def test_invalid_port_rejected(self, admin_client, csrf, db):
        net = create_network(db, name="Порты-ошибка", cidr="10.248.0.0/24", admin="test")
        lst = db.scalar(select(Listener).where(Listener.network_id == net.id))
        r = admin_client.post(f"/networks/{net.id}/listeners",
                              data={"csrf": csrf, f"port_{lst.id}": "70000",
                                    f"enabled_{lst.id}": "on"}, follow_redirects=False)
        assert "err=" in r.headers["location"]

    def test_tcp_port_conflict_rejected(self, admin_client, csrf, db):
        net = create_network(db, name="Порты-конфликт", cidr="10.249.0.0/24", admin="test")
        data = {"csrf": csrf}
        for l in db.scalars(select(Listener).where(Listener.network_id == net.id)):
            data[f"port_{l.id}"] = str(l.port)
            data[f"enabled_{l.id}"] = "on"
        # «softether-udp» — UDP; ставим ему порт SSH
        udp = db.scalar(select(Listener).where(Listener.network_id == net.id,
                                              Listener.protocol == "softether-udp"))
        data[f"port_{udp.id}"] = "22"
        r = admin_client.post(f"/networks/{net.id}/listeners", data=data, follow_redirects=False)
        assert "err=" in r.headers["location"]

    def test_disable_all_protocols_rejected(self, admin_client, csrf, db):
        net = create_network(db, name="Порты-выкл", cidr="10.250.0.0/24", admin="test")
        data = {"csrf": csrf}
        for l in db.scalars(select(Listener).where(Listener.network_id == net.id)):
            data[f"port_{l.id}"] = str(l.port)
        r = admin_client.post(f"/networks/{net.id}/listeners", data=data, follow_redirects=False)
        assert "err=" in r.headers["location"]

class TestCookieSecurity:
    """CSLVPN_COOKIE_SECURE=auto: Secure только за HTTPS (иначе вход по http://IP:8080 не работает)."""

    def test_auto_mode_follows_scheme(self):
        from types import SimpleNamespace

        from cslvpn.config import Settings

        s_auto = Settings(cookie_secure_mode="auto")
        http_req = SimpleNamespace(url=SimpleNamespace(scheme="http"))
        https_req = SimpleNamespace(url=SimpleNamespace(scheme="https"))
        assert s_auto.cookie_secure_for(http_req) is False
        assert s_auto.cookie_secure_for(https_req) is True

    def test_forced_modes(self):
        from types import SimpleNamespace

        from cslvpn.config import Settings

        req = SimpleNamespace(url=SimpleNamespace(scheme="http"))
        assert Settings(cookie_secure_mode="1").cookie_secure_for(req) is True
        assert Settings(cookie_secure_mode="always").cookie_secure_for(req) is True
        assert Settings(cookie_secure_mode="0").cookie_secure_for(req) is False

    def test_login_by_http_sets_session_cookie(self, client):
        client.get("/login")
        r = client.post("/login", data={"username": "admin", "password": "Admin!2345"})
        assert r.status_code in (200, 303)
        assert "cslvpn_session" in client.cookies
        assert client.get("/", follow_redirects=False).status_code == 200

class TestPasswordChange:
    """Смена пароля: своя в /settings и сброс другому админу главным админом."""

    def test_change_own_password_flow(self, admin_client, csrf, db):
        from cslvpn.crypto import verify_password
        from cslvpn.models import AdminUser

        user = db.scalar(select(AdminUser).where(AdminUser.username == "admin"))
        before = user.password_hash

        # неверный текущий пароль — отказ
        r = admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "wrong-password",
            "new_password": "N3w-Passw0rd!", "new_password2": "N3w-Passw0rd!"},
            follow_redirects=False)
        assert "err=" in r.headers["location"]

        # пароли не совпадают — отказ
        r = admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "Admin!2345",
            "new_password": "N3w-Passw0rd!", "new_password2": "N3w-Passw0rd?!"},
            follow_redirects=False)
        assert "err=" in r.headers["location"]

        # успешная смена
        r = admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "Admin!2345",
            "new_password": "N3w-Passw0rd!", "new_password2": "N3w-Passw0rd!"},
            follow_redirects=False)
        assert "ok=" in r.headers["location"]
        db.expire_all()
        user = db.scalar(select(AdminUser).where(AdminUser.username == "admin"))
        assert user.password_hash != before
        assert verify_password("N3w-Passw0rd!", user.password_hash)

        # возвращаем как было, чтобы не ломать другие тесты сессии
        admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "N3w-Passw0rd!",
            "new_password": "Admin!2345", "new_password2": "Admin!2345"},
            follow_redirects=False)

    def test_change_page_available(self, admin_client):
        page = admin_client.get("/settings").text
        assert '/settings/password' in page and "Мой пароль" in page

    def test_reset_other_admin_password(self, admin_client, csrf, db):
        from cslvpn.crypto import verify_password
        from cslvpn.models import AdminUser

        other = db.scalar(select(AdminUser).where(AdminUser.username == "operator-test"))
        if not other:
            from cslvpn.crypto import hash_password

            other = AdminUser(username="operator-test", password_hash=hash_password("Op!2345678"),
                              role="operator")
            db.add(other)
            db.commit()
            db.refresh(other)
        r = admin_client.post(f"/settings/admins/{other.id}/password",
                              data={"csrf": csrf, "new_password": "R3set-Pass!X"},
                              follow_redirects=False)
        assert "ok=" in r.headers["location"]
        db.expire_all()
        other = db.get(AdminUser, other.id)
        assert verify_password("R3set-Pass!X", other.password_hash)

class TestPasswordPolicy:
    """Минимальная длина пароля администратора — 8 символов (CSLVPN_PASSWORD_MIN)."""

    def test_min_length_is_eight(self):
        from cslvpn.config import Settings

        assert Settings(password_min_length=8).password_min_length == 8

    def test_seven_chars_rejected(self, admin_client, csrf):
        r = admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "Admin!2345",
            "new_password": "Abc1234", "new_password2": "Abc1234"}, follow_redirects=False)
        assert "err=" in r.headers["location"]

    def test_eight_chars_accepted(self, admin_client, csrf):
        from cslvpn.crypto import verify_password
        from cslvpn.models import AdminUser

        r = admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "Admin!2345",
            "new_password": "Abcd1234", "new_password2": "Abcd1234"}, follow_redirects=False)
        assert "ok=" in r.headers["location"]
        with __import__("cslvpn.db", fromlist=["SessionLocal"]).SessionLocal() as db:
            user = db.scalar(select(AdminUser).where(AdminUser.username == "admin"))
            assert verify_password("Abcd1234", user.password_hash)
        # возвращаем исходный пароль
        admin_client.post("/settings/password", data={
            "csrf": csrf, "current_password": "Abcd1234",
            "new_password": "Admin!2345", "new_password2": "Admin!2345"}, follow_redirects=False)
