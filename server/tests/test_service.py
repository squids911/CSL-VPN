import ipaddress

import pytest
from sqlalchemy import select

from cslvpn import ipam
from cslvpn.models import Listener, Member, Network
from cslvpn.service import (
    android_provisioning,
    check_master_password,
    client_bundle,
    create_enrollment_token,
    create_member,
    create_network,
    render_network_server_config,
    set_master_password,
    token_valid,
)


@pytest.fixture()
def net(db):
    existing = db.scalar(select(Network).where(Network.name == "Сервис-тест"))
    if existing:
        return existing
    return create_network(db, name="Сервис-тест", cidr="10.201.0.0/24", admin="test")


class TestNetworks:
    def test_create_network_has_only_wireguard_listener(self, db, net):
        """WireGuard-only: у сети ровно один листенер."""
        assert net.gateway == "10.201.0.1"
        protos = {l.protocol for l in db.scalars(select(Listener).where(Listener.network_id == net.id))}
        assert protos == {"wireguard"}

    def test_foreign_protocols_rejected_on_create(self, db):
        """Запрос любых протоколов, кроме WireGuard, отбрасывается."""
        n = create_network(db, name="Только WG", cidr="10.212.0.0/24",
                           protocols=["softether-sstp", "l2tp-ipsec", "openvpn"],
                           admin="test")
        protos = {l.protocol for l in db.scalars(select(Listener).where(Listener.network_id == n.id))}
        assert protos == {"wireguard"}

    def test_members_allocated_lower_half(self, db):
        """Адреса участников выдаются с начала подсети (пул SoftEther удалён)."""
        n = create_network(db, name="Половины", cidr="10.205.0.0/24", admin="test")
        for i in range(3):
            m, _ = create_member(db, network=n, hostname=f"half-{i}", admin="test")
            assert ipaddress.ip_address(m.vpn_ip) in ipaddress.ip_network("10.205.0.0/24")
        assert ipam.host_capacity(n.cidr) == 253

    def test_small_subnet_ok(self, db):
        n = create_network(db, name="Мелкая WG", cidr="10.214.0.0/29", admin="test")
        m, _ = create_member(db, network=n, hostname="tiny", admin="test")
        assert m.vpn_ip == "10.214.0.2"

    def test_wireguard_port_scheme(self, db, net):
        lst = db.scalar(select(Listener).where(
            Listener.network_id == net.id, Listener.protocol == "wireguard"))
        assert lst.port == 51820 + net.id

    def test_overlapping_cidr_rejected(self, db, net):
        with pytest.raises(ValueError, match="пересекается"):
            create_network(db, name="Дубль подсети", cidr="10.201.0.128/25")

    def test_duplicate_name_rejected(self, db, net):
        with pytest.raises(ValueError):
            create_network(db, name=net.name, cidr="10.202.0.0/24")

    def test_slug_transliterated(self, db):
        n = create_network(db, name="Офис Витебск", cidr="10.203.0.0/24", admin="test")
        assert n.slug == "ofis-vitebsk"


class TestMembers:
    def test_create_member_allocates_unique_ip(self, db, net):
        m1, sec1 = create_member(db, network=net, hostname="host1", admin="test")
        m2, sec2 = create_member(db, network=net, hostname="host2", admin="test")
        assert m1.vpn_ip != m2.vpn_ip
        assert m1.vpn_ip == "10.201.0.2"
        assert len(sec1["wg_private_key"]) > 40

    def test_hostname_deduplicated(self, db, net):
        a, _ = create_member(db, network=net, hostname="dup", admin="test")
        b, _ = create_member(db, network=net, hostname="dup", admin="test")
        assert a.hostname == "dup"
        assert b.hostname == "dup-2"

    def test_client_bundle_contains_wireguard_profiles(self, db, net):
        member, secrets = create_member(db, network=net, hostname="bundle", admin="test")
        bundle = client_bundle(db, member, secrets)
        assert set(bundle["configs"]) == {"wireguard", "wireguard-exit"}
        assert "AllowedIPs = 0.0.0.0/0" in bundle["configs"]["wireguard-exit"]["config"]
        wg = bundle["configs"]["wireguard"]["config"]
        assert "[Interface]" in wg and "[Peer]" in wg
        assert f"Address = {member.vpn_ip}/32" in wg
        assert "Endpoint = v.csl.by" in wg
        assert "PresharedKey" in wg

    def test_bundle_regenerated_without_plaintext_secrets(self, db, net):
        """Админ может выдать конфиг повторно — ключ берётся из зашифрованного хранилища."""
        member, _ = create_member(db, network=net, hostname="regen", admin="test")
        bundle = client_bundle(db, member, {})
        assert "PrivateKey" in bundle["configs"]["wireguard"]["config"]
        assert set(bundle["configs"]) == {"wireguard", "wireguard-exit"}

    def test_split_tunnel_allowed_ips(self, db):
        n = create_network(db, name="Сплит-тест", cidr="10.204.0.0/24",
                           allow_internet=False, split_tunnel_cidrs="10.0.0.0/8", admin="test")
        m, s = create_member(db, network=n, hostname="split", admin="test")
        cfg = client_bundle(db, m, s)["configs"]["wireguard"]["config"]
        assert "AllowedIPs = 10.204.0.0/24, 10.0.0.0/8" in cfg

    def test_default_is_subnet_only(self, db, net):
        """VPN — только связанность внутри подсети: клиент не получает маршрут по умолчанию."""
        m, s = create_member(db, network=net, hostname="subnet-only", admin="test")
        cfg = client_bundle(db, m, s)["configs"]["wireguard"]["config"]
        assert f"AllowedIPs = {net.cidr}" in cfg
        assert "0.0.0.0/0" not in cfg

    def test_new_network_has_no_internet_transit(self, db):
        n = create_network(db, name="Без транзита", cidr="10.207.0.0/24", admin="test")
        assert n.allow_internet is False

    def test_blocked_peer_marked_in_server_config(self, db, net):
        m, _ = create_member(db, network=net, hostname="blocked-host", admin="test")
        m.status = "blocked"
        db.commit()
        conf = render_network_server_config(db, net)["wireguard"]
        assert "# blocked" in conf


class TestTokens:
    def test_token_lifecycle(self, db, net):
        tok = create_enrollment_token(db, net, admin_id=None, ttl_days=1, max_uses=1)
        ok, _ = token_valid(tok)
        assert ok
        tok.uses = 1
        ok, reason = token_valid(tok)
        assert not ok and "использован" in reason

    def test_expired_token(self, db, net):
        from datetime import timedelta

        from cslvpn.models import utcnow

        tok = create_enrollment_token(db, net, admin_id=None, ttl_days=1)
        tok.expires_at = utcnow() - timedelta(minutes=1)
        ok, reason = token_valid(tok)
        assert not ok and "истёк" in reason


class TestMasterPassword:
    def _net(self, db, password="CSL-SECRET-2026"):
        from sqlalchemy import select as _select

        existing = db.scalar(_select(Network).where(Network.name == "Мастер-пароль"))
        if existing:
            return existing
        return create_network(db, name="Мастер-пароль", cidr="10.231.0.0/24",
                              master_password=password, master_password_hint="у админа",
                              admin="test")

    def test_password_required(self, db):
        net = self._net(db)
        ok, reason = check_master_password(net, "")
        assert not ok and "Требуется" in reason

    def test_correct_password_accepted(self, db):
        net = self._net(db)
        assert check_master_password(net, "CSL-SECRET-2026")[0]
        # удобные формы: без дефисов, в верхнем регистре
        assert check_master_password(net, "CSLSECRET2026")[0]
        assert check_master_password(net, "csl-secret-2026")[0]

    def test_wrong_password_rejected(self, db):
        net = self._net(db)
        ok, reason = check_master_password(net, "неверный")
        assert not ok and "Неверный" in reason

    def test_token_bypasses_password(self, db):
        net = self._net(db)
        assert check_master_password(net, "", token_ok=True)[0]

    def test_password_can_be_changed_and_reset(self, db):
        net = self._net(db, "OLD-PASS-111")
        set_master_password(db, net, "NEW-PASS-222", hint="новый", admin="test")
        db.refresh(net)
        assert check_master_password(net, "NEW-PASS-222")[0]
        assert not check_master_password(net, "OLD-PASS-111")[0]
        set_master_password(db, net, "", admin="test")
        db.refresh(net)
        assert net.master_password_hash == ""

    def test_password_not_stored_in_plaintext(self, db):
        from sqlalchemy import select as _select

        net = db.scalar(_select(Network).where(Network.name == "Плейнтекст-проверка"))
        if not net:
            net = create_network(db, name="Плейнтекст-проверка", cidr="10.206.0.0/24",
                                 master_password="PLAINTEXT-CHECK-1", admin="test")
        assert "PLAINTEXT" not in net.master_password_hash
        assert net.master_password_hash.startswith("pbkdf2_sha256$")


class TestAndroidProvisioning:
    def test_android_payload(self, db, net):
        member, _ = create_member(db, network=net, hostname="android-1",
                                  device_os="android", admin="test")
        data = android_provisioning(db, member)
        assert data["recommended"] == "wireguard"
        assert "wireguard" in data["protocols"]
        assert data["protocols"]["wireguard"]["config"].startswith("# CSL-VPN")
        # WireGuard-only: сетевой профиль + профиль выхода в интернет.
        assert set(data["protocols"]) == {"wireguard", "wireguard-exit"}
        assert "0.0.0.0/0" in data["protocols"]["wireguard-exit"]["config"]
        assert data["protocols"]["wireguard-exit"]["filename"].endswith("-internet.conf")
        assert data["wireguard_qr_svg"].lstrip().startswith("<svg")
        assert data["wireguard_exit_qr_svg"].lstrip().startswith("<svg")

    def test_qr_is_valid_svg(self, db, net):
        from cslvpn.service import qr_svg

        svg = qr_svg("WIREGUARD-CONFIG-TEST")
        assert svg.startswith("<svg") and "</svg>" in svg
