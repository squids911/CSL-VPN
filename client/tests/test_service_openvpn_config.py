from types import SimpleNamespace
import pytest
from cslvpn_client.service_openvpn_config import parse_openvpn_config

# Base64 fixture is deliberately not a real certificate; this parser only checks
# PEM syntax. OpenVPN itself must validate the DER and the peer before use.
TEXT = '''# server profile
client
dev tun
proto udp
remote v.csl.by 1194
nobind
persist-key
persist-tun
resolv-retry infinite
auth-user-pass
cipher AES-128-CBC
auth SHA1
<ca>
-----BEGIN CERTIFICATE-----
QUJDRA==
-----END CERTIFICATE-----
</ca>
remote-cert-tls server
<auth-user-pass>
ci-user@HUB
fake-password
</auth-user-pass>
Username=ci-user
Password=fake-password
Hub=HUB
'''

def profile(text=TEXT, **kwargs):
    values = dict(enrolled=True, protocol='softether-openvpn', office_mode=False,
        configs={'softether-openvpn': {'config': text}}, vpn_ip='10.93.0.4',
        network_cidr='10.93.0.0/24', extra_routes='10.254.100.0/24')
    values.update(kwargs)
    return SimpleNamespace(**values)


def test_server_template_reduced_to_structured_fields():
    item = parse_openvpn_config(profile())
    assert item.endpoint == 'v.csl.by:1194' and item.login == 'ci-user@HUB'
    assert item.routes == ('10.93.0.0/24', '10.254.100.0/24')
    assert 'fake-password' not in repr(item) and 'ci-user' not in repr(item)


@pytest.mark.parametrize('text', [TEXT + '\nup C:\\evil.bat', TEXT + '\nplugin evil.dll',
    TEXT + '\nroute 0.0.0.0 0.0.0.0', TEXT.replace('proto udp', 'proto tcp'),
    TEXT.replace('remote-cert-tls server', 'remote-cert-tls client'),
    TEXT.replace('remote v.csl.by 1194', 'remote v.csl.by 0'),
    TEXT.replace('Username=ci-user', 'Username=other'),
    TEXT.replace('-----BEGIN CERTIFICATE-----', '-----BEGIN PRIVATE KEY-----'),
    TEXT.replace('auth-user-pass\n', 'auth-user-pass c:\\passwords\n', 1),
    TEXT.replace('</ca>', ''), TEXT + '\nremote evil 1194'])
def test_reject_scripts_redirects_inconsistent_credentials_or_bad_certificate(text):
    with pytest.raises(ValueError) as exc: parse_openvpn_config(profile(text))
    assert 'fake-password' not in str(exc.value)


@pytest.mark.parametrize('changes', [dict(extra_routes='0.0.0.0/0'), dict(office_mode=True),
    dict(vpn_ip='10.94.0.1'), dict(network_cidr='0.0.0.0/0'), dict(protocol='wireguard')])
def test_reject_non_split_routes_or_unavailable_profile(changes):
    with pytest.raises(ValueError): parse_openvpn_config(profile(**changes))


def test_render_has_no_untrusted_directives_and_has_only_split_routes():
    from cslvpn_client.service_openvpn_config import render_openvpn_config
    rendered = render_openvpn_config(parse_openvpn_config(profile()))
    assert 'route-nopull\n' in rendered and 'script-security 0\n' in rendered
    assert 'data-ciphers AES-128-CBC\n' in rendered
    assert 'route 10.93.0.0 255.255.255.0 vpn_gateway\n' in rendered
    assert 'route 10.254.100.0 255.255.255.0 vpn_gateway\n' in rendered
    assert 'remote-cert-tls server\n' in rendered and 'redirect-gateway' not in rendered
    assert 'peer-fingerprint E1:2E:11:5A:CF:45:52:B2:56:8B:55:E9:3C:BD:39:39:4C:4E:F8:1C:82:44:7F:AF:C9:97:88:2A:02:D2:36:77\n' in rendered
    assert '<auth-user-pass>\nci-user@HUB\nfake-password\n</auth-user-pass>' in rendered
    assert 'Username=' not in rendered and 'Password=' not in rendered


def test_renderer_revalidates_even_if_data_class_is_forged():
    from dataclasses import replace
    from cslvpn_client.service_openvpn_config import render_openvpn_config
    good = parse_openvpn_config(profile())
    for bad in (replace(good, endpoint='vpn:1194\nup evil'), replace(good, password='x\n</auth-user-pass>'),
                replace(good, routes=('0.0.0.0/0',)), replace(good, ca_pem=good.ca_pem + '</ca>\nup evil')):
        with pytest.raises(ValueError): render_openvpn_config(bad)


def test_management_config_does_not_embed_credentials():
    from cslvpn_client.service_openvpn_config import render_openvpn_config
    text = render_openvpn_config(parse_openvpn_config(profile()), management_credentials=True)
    assert 'management-query-passwords\n' in text
    assert '<auth-user-pass>' not in text
    assert 'ci-user' not in text and 'fake-password' not in text
    assert 'peer-fingerprint ' in text and 'route-nopull\n' in text
