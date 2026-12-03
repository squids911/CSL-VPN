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
