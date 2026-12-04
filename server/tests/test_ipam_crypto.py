import base64

import pytest

from cslvpn import ipam
from cslvpn.crypto import (
    hash_password,
    seal,
    unseal,
    verify_password,
    wg_generate_keypair,
    wg_pubkey_from_private,
    wg_validate_pubkey,
)


class TestIPAM:
    def test_gateway_is_first_host(self):
        assert ipam.gateway_for("10.90.0.0/24") == "10.90.0.1"

    def test_capacity_excludes_network_gateway_broadcast(self):
        assert ipam.host_capacity("10.90.0.0/24") == 253
        assert ipam.host_capacity("10.90.0.0/29") == 5

    def test_allocate_skips_gateway_and_used(self):
        assert ipam.allocate("10.10.0.0/24", [], None) == "10.10.0.2"
        assert ipam.allocate("10.10.0.0/24", ["10.10.0.2", "10.10.0.3"], None) == "10.10.0.4"

    def test_requested_ip_honoured(self):
        assert ipam.allocate("10.10.0.0/24", ["10.10.0.2"], None, "10.10.0.50") == "10.10.0.50"

    def test_requested_reserved_ip_rejected(self):
        with pytest.raises(ipam.IPAMError):
            ipam.allocate("10.10.0.0/24", [], None, "10.10.0.1")
        with pytest.raises(ipam.IPAMError):
            ipam.allocate("10.10.0.0/24", [], None, "10.10.1.5")

    def test_small_subnet_rejected(self):
        with pytest.raises(ipam.IPAMError):
            ipam.parse_cidr("10.0.0.0/30")

    def test_hub_plan_splits_subnet(self):
        plan = ipam.hub_plan("10.93.0.0/24")
        assert str(plan.wg_net) == "10.93.0.0/25"
        assert str(plan.hub_net) == "10.93.0.128/25"
        assert plan.tap_ip == "10.93.0.129"
        assert plan.host_ip == "10.93.0.254"
        assert plan.pool_start == "10.93.0.130" and plan.pool_end == "10.93.0.253"
        assert plan.mask == "255.255.255.128" and plan.prefixlen == 25

    def test_hub_plan_smallest_supported(self):
        plan = ipam.hub_plan("10.93.0.0/28")
        assert str(plan.wg_net) == "10.93.0.0/29"
        assert plan.tap_ip == "10.93.0.9" and plan.host_ip == "10.93.0.14"
        assert plan.pool_start == "10.93.0.10" and plan.pool_end == "10.93.0.13"

    def test_hub_plan_none_for_small_subnet(self):
        assert ipam.hub_plan("10.93.0.0/29") is None

    def test_capacity_with_softether(self):
        assert ipam.host_capacity("10.90.0.0/24", softether=True) == 125
        assert ipam.host_capacity("10.90.0.0/28", softether=True) == 5
        assert ipam.host_capacity("10.90.0.0/29", softether=True) == 5

    def test_allocate_respects_pool(self):
        assert ipam.allocate("10.93.0.0/24", [], "10.93.0.1", pool="10.93.0.0/25") == "10.93.0.2"
        with pytest.raises(ipam.IPAMError, match="SoftEther"):
            ipam.allocate("10.93.0.0/24", [], "10.93.0.1", "10.93.0.200", pool="10.93.0.0/25")

    def test_overlaps(self):
        assert ipam.overlaps("10.0.0.0/16", "10.0.5.0/24")
        assert not ipam.overlaps("10.0.0.0/24", "10.0.1.0/24")

    def test_exhaustion(self):
        # /29: .1 шлюз, .2-.6 хосты
        used = [f"10.5.5.{i}" for i in range(2, 7)]
        with pytest.raises(ipam.IPAMError):
            ipam.allocate("10.5.5.0/29", used)


class TestCrypto:
    def test_password_roundtrip(self):
        h = hash_password("S3cret-Passw0rd")
        assert verify_password("S3cret-Passw0rd", h)
        assert not verify_password("wrong", h)
        assert h.startswith("pbkdf2_sha256$")

    def test_wireguard_keypair_is_valid_curve25519(self):
        priv, pub = wg_generate_keypair()
        assert wg_validate_pubkey(pub)
        assert wg_pubkey_from_private(priv) == pub
        assert len(base64.b64decode(priv)) == 32

    def test_seal_unseal(self):
        blob = seal("master", "секрет-пароль", b"softether")
        assert blob != "секрет-пароль"
        assert unseal("master", blob, b"softether") == "секрет-пароль"
        with pytest.raises(Exception):
            unseal("other", blob, b"softether")

    def test_invalid_pubkey_rejected(self):
        assert not wg_validate_pubkey("not-a-key")
        assert not wg_validate_pubkey(base64.b64encode(b"x" * 31).decode())


class TestDataDirFallback:
    """Каталог данных недоступен (как /opt/cslvpn/server/data под root) — не падаем."""

    def test_prepare_uses_writable_fallback(self, tmp_path, monkeypatch):
        from cslvpn.config import Settings

        ro_dir = tmp_path / "opt" / "server" / "data"
        ro_dir.mkdir(parents=True)
        ro_dir.chmod(0o500)  # только чтение
        fallback = tmp_path / "varlib"
        fallback.mkdir()

        monkeypatch.setenv("CSLVPN_DATA", str(ro_dir / "sub"))
        cfg = Settings()
        assert cfg.data_dir == (ro_dir / "sub").resolve()
        monkeypatch.setattr(
            Settings, "_fallback_data_dir", lambda self: fallback.resolve()
        )
        cfg.prepare()
        assert cfg.data_dir.exists()
        assert cfg.downloads_dir.exists()
        assert cfg.data_dir.parent == fallback.resolve() or cfg.data_dir == fallback.resolve()

    def test_prepare_ok_when_writable(self, tmp_path, monkeypatch):
        from cslvpn.config import Settings

        monkeypatch.setenv("CSLVPN_DATA", str(tmp_path / "d"))
        monkeypatch.setenv("CSLVPN_DOWNLOADS", str(tmp_path / "d" / "downloads"))
        cfg = Settings()
        cfg.prepare()
        assert (tmp_path / "d").is_dir()
        assert (tmp_path / "d" / "downloads").is_dir()
