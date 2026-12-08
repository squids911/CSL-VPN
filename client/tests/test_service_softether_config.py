from types import SimpleNamespace
import pytest
from cslvpn_client.service_softether_config import parse_softether_config

TEXT = '''# server profile
AccountName=CSL-VPN CSL_TEST
Hostname=v.csl.by
Port=5555
Hub=CSL_TEST
Username=u12345678
Password=fake_secret-value
Encrypt=1
Cipher=AES128-SHA
# CSL-Server-Cert: -----BEGIN CERTIFICATE-----
# CSL-Server-Cert: QUJDRA==
# CSL-Server-Cert: -----END CERTIFICATE-----
'''

def profile(text=TEXT, **kwargs):
    values = dict(enrolled=True, protocol='softether-udp', office_mode=False,
        configs={'softether-udp': {'config': text}}, vpn_ip='10.93.0.4',
        network_cidr='10.93.0.0/24', extra_routes='10.254.100.0/24')
    values.update(kwargs)
    return SimpleNamespace(**values)


def test_softether_profile_is_structured_and_credentials_not_in_repr():
    cfg = parse_softether_config(profile())
    assert cfg.endpoint == 'v.csl.by:5555' and cfg.hub == 'CSL_TEST'
    assert cfg.routes == ('10.93.0.0/24', '10.254.100.0/24')
    assert 'fake_secret-value' not in repr(cfg) and 'u12345678' not in repr(cfg)


@pytest.mark.parametrize('text', [TEXT.replace('Encrypt=1', 'Encrypt=0'),
    TEXT.replace('Cipher=AES128-SHA', 'Cipher=NONE'), TEXT + 'Password=second\n',
    TEXT + 'AccountDelete=someone-else\n', TEXT.replace('Port=5555', 'Port=0'),
    TEXT.replace('u12345678', 'user /NICNAME:evil'),
    TEXT.replace('fake_secret-value', 'password\nAccountDelete=other')])
def test_reject_unsafe_softether_values(text):
    with pytest.raises(ValueError) as exc: parse_softether_config(profile(text))
    assert 'fake_secret-value' not in str(exc.value)


@pytest.mark.parametrize('changes', [dict(extra_routes='0.0.0.0/0'), dict(office_mode=True),
    dict(vpn_ip='10.94.0.1'), dict(network_cidr='0.0.0.0/0'), dict(protocol='wireguard')])
def test_reject_non_split_routes_and_unavailable_profile(changes):
    with pytest.raises(ValueError): parse_softether_config(profile(**changes))


@pytest.mark.parametrize('text', [
    TEXT.split('# CSL-Server-Cert:', 1)[0],
    TEXT.replace('QUJDRA==', '!!!!'),
    TEXT.replace('-----END CERTIFICATE-----', '-----END PRIVATE KEY-----'),
    TEXT + '# CSL-Server-Cert: -----END CERTIFICATE-----\n',
])
def test_no_softether_server_trust_downgrade(text):
    with pytest.raises(ValueError): parse_softether_config(profile(text))
