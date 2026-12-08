from types import SimpleNamespace
import pytest
from cslvpn_client.service_sstp_config import SstpConfig, parse_sstp_config, validate_sstp_config

TEXT = '''# server profile
[SSTP]
Server=v.csl.by:4443
Username=ci-user
Password=fake-password
AuthType=MSCHAPv2
TLSVerify=1
Hub=CSL_TEST
'''

def profile(text=TEXT, **kwargs):
    fields = dict(enrolled=True, protocol='softether-sstp', office_mode=False,
        configs={'softether-sstp': {'config': text}}, vpn_ip='10.93.0.4',
        network_cidr='10.93.0.0/24', extra_routes='10.254.100.0/24')
    fields.update(kwargs)
    return SimpleNamespace(**fields)


def test_server_profile_hub_login_and_split_routes():
    cfg = parse_sstp_config(profile())
    assert cfg.server == 'v.csl.by:4443'
    assert cfg.username == 'ci-user@CSL_TEST'
    assert cfg.routes == ('10.93.0.0/24', '10.254.100.0/24')
    assert 'fake-password' not in repr(cfg) and 'ci-user' not in repr(cfg)


@pytest.mark.parametrize('text', [TEXT.replace('TLSVerify=1', 'TLSVerify=0'),
    TEXT.replace('TLSVerify=1\n', ''), TEXT.replace('MSCHAPv2', 'PAP'),
    TEXT.replace('v.csl.by:4443', "v.csl.by';whoami;#:4443"),
    TEXT.replace('v.csl.by:4443', 'vpn:0'), TEXT.replace('ci-user', 'ci@evil'),
    TEXT.replace('Hub=CSL_TEST', 'Hub=CSL_TEST@evil'), TEXT + 'Server=evil:443\n',
    TEXT.replace('fake-password', '*' * 16), TEXT.replace('fake-password', '😀' * 129)])
def test_reject_invalid_or_unsafe_profile(text):
    with pytest.raises(ValueError) as exc: parse_sstp_config(profile(text))
    assert 'fake-password' not in str(exc.value)


@pytest.mark.parametrize('changes', [dict(extra_routes='0.0.0.0/0'), dict(office_mode=True),
    dict(vpn_ip='10.94.0.1'), dict(network_cidr='0.0.0.0/0'), dict(protocol='wireguard')])
def test_reject_invalid_profile_or_routes(changes):
    with pytest.raises(ValueError): parse_sstp_config(profile(**changes))


def test_validate_script_arguments_independently():
    validate_sstp_config(SstpConfig('vpn.example:4443', 'u@h', 'p', ('10.93.0.0/24',)))
    for server, routes in [("host';whoami;#:4443", ('10.93.0.0/24',)),
                           ('host:4443', ("10.93.0.0/24';evil",)),
                           ('host:4443', ('0.0.0.0/0',))]:
        with pytest.raises(ValueError): validate_sstp_config(SstpConfig(server, 'u', 'p', routes))


def test_system_sstp_script_contains_no_credentials_and_keeps_cert_validation(monkeypatch, tmp_path):
    from cslvpn_client.service_l2tp_windows import WindowsSystemL2tpProfiles
    p = WindowsSystemL2tpProfiles.__new__(WindowsSystemL2tpProfiles)
    p.phonebook = tmp_path / 'rasphone.pbk'
    monkeypatch.setattr(p, 'prepare_secure_phonebook', lambda: None)
    monkeypatch.setattr(p, 'require_secure_phonebook', lambda: None)
    available = iter([True, False]); monkeypatch.setattr(p, 'available', lambda _: next(available))
    scripts = []; monkeypatch.setattr(p, '_run', scripts.append)
    cfg = parse_sstp_config(profile())
    p.create('cslv-' + 'f' * 20, cfg)
    assert len(scripts) == 1
    script = scripts[0]
    assert '-TunnelType Sstp' in script and "'v.csl.by:4443'" in script
    assert '-SplitTunneling' in script and '10.93.0.0/24' in script
    assert cfg.username not in script and cfg.password not in script
    assert 'RememberCredential' not in script and 'Skip' not in script


def test_system_sstp_never_runs_invalid_script(monkeypatch):
    from cslvpn_client.service_l2tp_windows import WindowsSystemL2tpProfiles
    p = WindowsSystemL2tpProfiles.__new__(WindowsSystemL2tpProfiles)
    monkeypatch.setattr(p, 'prepare_secure_phonebook', lambda: None)
    monkeypatch.setattr(p, '_run', lambda _: pytest.fail('executed unsafe script'))
    with pytest.raises(ValueError):
        p.create('cslv-' + 'f' * 20, SstpConfig("x';evil;#:443", 'u', 'p', ('10.0.0.0/8',)))
