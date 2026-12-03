import pytest
from sqlalchemy import select

from cslvpn.models import Listener, Member, Network
from cslvpn.service import (
    client_bundle,
    create_enrollment_token,
    create_member,
    create_network,
    render_network_server_config,
    token_valid,
)


@pytest.fixture()
def net(db):
    existing = db.scalar(select(Network).where(Network.name == "Сервис-тест"))
    if existing:
        return existing
    return create_network(db, name="Сервис-тест", cidr="10.201.0.0/24", admin="test")


class TestNetworks:
    def test_create_network_sets_gateway_and_listeners(self, db, net):
        assert net.gateway == "10.201.0.1"
        protos = {l.protocol for l in db.scalars(select(Listener).where(Listener.network_id == net.id))}
        assert {"wireguard", "softether-sstp", "softether-l2tp"} <= protos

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

    def test_client_bundle_contains_all_protocols(self, db, net):
        member, secrets = create_member(db, network=net, hostname="bundle", admin="test")
        bundle = client_bundle(db, member, secrets)
        assert set(bundle["configs"]) == {"wireguard", "softether-sstp", "softether-l2tp"}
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
        se = bundle["configs"]["softether-sstp"]["config"]
        assert "Password=<перевыпустите" not in se

    def test_split_tunnel_allowed_ips(self, db):
        n = create_network(db, name="Сплит-тест", cidr="10.204.0.0/24",
                           allow_internet=False, split_tunnel_cidrs="10.0.0.0/8", admin="test")
        m, s = create_member(db, network=n, hostname="split", admin="test")
        cfg = client_bundle(db, m, s)["configs"]["wireguard"]["config"]
        assert "AllowedIPs = 10.204.0.0/24, 10.0.0.0/8" in cfg

    def test_full_tunnel_allowed_ips(self, db, net):
        m, s = create_member(db, network=net, hostname="full", admin="test")
        cfg = client_bundle(db, m, s)["configs"]["wireguard"]["config"]
        assert "AllowedIPs = 0.0.0.0/0" in cfg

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
