"""Правила пересылки VPN↔VPN и VPN↔LAN."""
import pytest

from cslvpn.netfilter import FORWARD_CHAIN, NAT_CHAIN, VpnSegment, render_rules

WG = VpnSegment("csl1", "10.93.0.0/24", allow_lan=True)
TAP = VpnSegment("tap_csl1", "10.93.0.0/24", allow_lan=True)


def test_vpn_to_vpn_all_directions():
    fwd, _ = render_rules([WG, TAP], lan_nets=[], wan_iface="ens33", lan_nat=False)
    for src, dst in (("csl1", "csl1"), ("csl1", "tap_csl1"), ("tap_csl1", "csl1"), ("tap_csl1", "tap_csl1")):
        assert f"-A {FORWARD_CHAIN} -i {src} -o {dst} -j ACCEPT" in fwd
    assert f":{FORWARD_CHAIN} - [0:0]" in fwd and f"-F {FORWARD_CHAIN}" in fwd
    assert fwd.rstrip().endswith("COMMIT")


def test_lan_rules_with_masquerade():
    fwd, nat = render_rules([WG], lan_nets=["10.254.100.0/24"], wan_iface="ens33", lan_nat=True)
    assert len(nat.splitlines()) == len(set(nat.splitlines()))  # без дубликатов
    assert f"-A {FORWARD_CHAIN} -i csl1 -o ens33 -d 10.254.100.0/24 -j ACCEPT" in fwd
    assert f"-A {FORWARD_CHAIN} -i ens33 -o csl1 -s 10.254.100.0/24 -j ACCEPT" in fwd
    assert f"-A {NAT_CHAIN} -s 10.93.0.0/24 -o ens33 -d 10.254.100.0/24 -j MASQUERADE" in nat
    # csl1 и tap_csl1 одной сети дают одинаковое правило masquerade — оно должно быть одно
    _, nat2 = render_rules([WG, TAP], lan_nets=["10.254.100.0/24"], wan_iface="ens33", lan_nat=True)
    assert nat2.count("MASQUERADE") == 1


def test_lan_rules_without_nat():
    fwd, nat = render_rules([WG], lan_nets=["10.254.100.0/24"], wan_iface="ens33", lan_nat=False)
    assert "-d 10.254.100.0/24 -j ACCEPT" in fwd
    assert "MASQUERADE" not in nat  # цепочку nat нужно удалить


def test_lan_disabled_for_network():
    seg = VpnSegment("csl2", "10.94.0.0/24", allow_lan=False)
    fwd, nat = render_rules([seg], lan_nets=["10.254.100.0/24"], wan_iface="ens33", lan_nat=True)
    assert "ens33" not in fwd
    assert "MASQUERADE" not in nat


def test_internet_transit():
    seg = VpnSegment("csl3", "10.95.0.0/24", allow_internet=True)
    fwd, nat = render_rules([seg], lan_nets=[], wan_iface="ens33", lan_nat=False)
    assert f"-A {FORWARD_CHAIN} -i csl3 -o ens33 -s 10.95.0.0/24 -j ACCEPT" in fwd
    assert f"-A {NAT_CHAIN} -s 10.95.0.0/24 -o ens33 -j MASQUERADE" in nat


def test_everything_else_on_vpn_interfaces_is_dropped():
    fwd, _ = render_rules([WG, TAP], lan_nets=["10.254.100.0/24"], wan_iface="ens33", lan_nat=True)
    lines = [ln for ln in fwd.splitlines() if ln.startswith("-A ")]
    drops = [f"-A {FORWARD_CHAIN} {d} {i} -j DROP"
             for i in ("csl1", "tap_csl1") for d in ("-i", "-o")]
    assert lines[-4:] == drops  # последние правила цепочки — запрет остального
    for iface in ("csl1", "tap_csl1"):
        for direction in ("-i", "-o"):
            # DROP стоит после всех ACCEPT — иначе разрешённый трафик не пройдёт
            accept = [ln for ln in lines if f" {direction} {iface} " in ln and ln.endswith("ACCEPT")]
            assert accept and all(lines.index(a) < len(lines) - 4 for a in accept)


def test_invalid_names_rejected():
    with pytest.raises(ValueError):
        render_rules([WG], lan_nets=[], wan_iface="ens33; rm -rf /", lan_nat=False)
    with pytest.raises(ValueError):
        render_rules([VpnSegment("csl1; x", "10.93.0.0/24")], lan_nets=[], wan_iface="ens33", lan_nat=False)
    with pytest.raises(ValueError):
        render_rules([WG], lan_nets=["not-a-net"], wan_iface="ens33", lan_nat=False)
