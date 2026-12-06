"""Parse only CSL-issued OpenVPN templates; never execute supplied directives.

Preparation only: there is no OpenVPN process/service integration here yet.
The eventual platform must secure credential storage and own process cleanup.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from .service_certificate import certificate_der, certificate_fingerprint
from .service_l2tp_config import validated_routes
from .service_wireguard import _endpoint


@dataclass(frozen=True)
class OpenVpnConfig:
    endpoint: str
    login: str = field(repr=False)
    password: str = field(repr=False)
    ca_pem: str = field(repr=False)
    routes: tuple[str, ...]


def parse_openvpn_config(profile):
    if not profile.enrolled or profile.protocol != 'softether-openvpn' or profile.office_mode:
        raise ValueError('invalid OpenVPN profile')
    try: text = profile.configs['softether-openvpn']['config']
    except (KeyError, TypeError): raise ValueError('missing OpenVPN profile') from None
    if type(text) is not str or not text or len(text) > 65536 or '\x00' in text:
        raise ValueError('invalid OpenVPN profile')
    lines = text.splitlines()
    flags = set()
    variables = {}
    blocks = {}
    index = 0
    while index < len(lines):
        line = lines[index].strip(); index += 1
        if not line or line.startswith(('#', ';')): continue
        if line in ('<ca>', '<auth-user-pass>'):
            block = line[1:-1]
            if block in blocks: raise ValueError('duplicate OpenVPN block')
            content = []
            while index < len(lines) and lines[index].strip() != f'</{block}>':
                part = lines[index].strip(); index += 1
                if not part or '<' in part or '>' in part: raise ValueError('invalid OpenVPN block')
                content.append(part)
            if index == len(lines): raise ValueError('unterminated OpenVPN block')
            index += 1
            blocks[block] = content
            continue
        simple_flags = {'client', 'nobind', 'persist-key', 'persist-tun', 'auth-user-pass'}
        if line in simple_flags:
            if line in flags: raise ValueError('duplicate OpenVPN directive')
            flags.add(line); continue
        if '=' in line:
            key, value = (part.strip() for part in line.split('=', 1))
            key = key.lower()
            if key not in {'username', 'password', 'hub'}: raise ValueError('invalid OpenVPN metadata')
        else:
            key, sep, value = line.partition(' ')
            value = value.strip()
            if not sep or key not in {'dev', 'proto', 'remote', 'resolv-retry', 'cipher', 'auth', 'remote-cert-tls'}:
                raise ValueError('invalid OpenVPN directive')
        if key in variables or not value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError('invalid OpenVPN directive')
        variables[key] = value
    expected = {'dev': 'tun', 'proto': 'udp', 'resolv-retry': 'infinite',
                'cipher': 'AES-128-CBC', 'auth': 'SHA1'}
    if any(variables.get(k) != v for k, v in expected.items()) or flags != {
            'client', 'nobind', 'persist-key', 'persist-tun', 'auth-user-pass'}:
        raise ValueError('invalid OpenVPN settings')
    if variables.get('remote-cert-tls', 'server') != 'server': raise ValueError('invalid certificate policy')
    remote = variables.get('remote', '').split()
    if len(remote) != 2 or ':' in remote[0]: raise ValueError('invalid OpenVPN endpoint')
    endpoint = ':'.join(remote)
    if _endpoint(endpoint) != endpoint: raise ValueError('invalid OpenVPN endpoint')
    credentials = blocks.get('auth-user-pass', [])
    if len(credentials) != 2: raise ValueError('invalid OpenVPN credentials')
    for value in credentials:
        if len(value) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError('invalid OpenVPN credentials')
    username, password, hub = (variables.get(k, '') for k in ('username', 'password', 'hub'))
    if (not username or not hub or '@' in username or '@' in hub
            or credentials != [username + '@' + hub, password]):
        raise ValueError('inconsistent OpenVPN identity')
    ca = blocks.get('ca', [])
    if (len(ca) < 3 or ca[0] != '-----BEGIN CERTIFICATE-----' or ca[-1] != '-----END CERTIFICATE-----'
            or len(ca) > 100 or any(len(line) > 100 for line in ca[1:-1])):
        raise ValueError('missing OpenVPN CA certificate')
    pem = '\n'.join(ca) + '\n'
    try:
        certificate_der(pem)
    except (ValueError, TypeError): raise ValueError('invalid OpenVPN CA certificate') from None
    return OpenVpnConfig(endpoint, credentials[0], credentials[1], pem, validated_routes(profile))


def render_openvpn_config(config, *, management_credentials=False):
    """Render from validated primitives, never from arbitrary supplied options.

    By default returns plaintext containing credentials. With
    management_credentials=True the username/password are omitted and must be
    supplied over a separately authenticated management channel. Neither mode
    is wired to an OS process. Never log configuration or pass secrets in argv.
    """
    import ipaddress
    if type(config) is not OpenVpnConfig or type(management_credentials) is not bool:
        raise ValueError('invalid OpenVPN configuration')
    if type(config.endpoint) is not str or _endpoint(config.endpoint) != config.endpoint or config.endpoint.startswith('['):
        raise ValueError('invalid OpenVPN endpoint')
    for value in (config.login, config.password):
        if (type(value) is not str or not value or len(value) > 256
                or any(ord(ch) < 32 or ord(ch) == 127 or ch in '<>' for ch in value)):
            raise ValueError('invalid OpenVPN credentials')
    if type(config.ca_pem) is not str or len(config.ca_pem) > 12000:
        raise ValueError('invalid OpenVPN CA certificate')
    ca_lines = config.ca_pem.splitlines()
    if (len(ca_lines) < 3 or ca_lines[0] != '-----BEGIN CERTIFICATE-----'
            or ca_lines[-1] != '-----END CERTIFICATE-----'
            or any(len(line) > 100 or '<' in line or '>' in line for line in ca_lines)):
        raise ValueError('invalid OpenVPN CA certificate')
    try:
        certificate_der(config.ca_pem)
    except (ValueError, TypeError): raise ValueError('invalid OpenVPN CA certificate') from None
    if type(config.routes) is not tuple or not 1 <= len(config.routes) <= 64:
        raise ValueError('invalid OpenVPN routes')
    route_lines = []
    for text in config.routes:
        try:
            net = ipaddress.ip_network(text, strict=True)
            if net.version != 4 or not net.prefixlen or str(net) != text: raise ValueError()
        except (TypeError, ValueError): raise ValueError('invalid OpenVPN routes') from None
        route_lines.append(f'route {net.network_address} {net.netmask} vpn_gateway')
    host, port = config.endpoint.rsplit(':', 1)
    return '\n'.join([
        'client', 'dev tun', 'proto udp', f'remote {host} {port}', 'nobind',
        'persist-key', 'persist-tun', 'resolv-retry infinite', 'auth-user-pass',
        'cipher AES-128-CBC', 'data-ciphers AES-128-CBC', 'auth SHA1', 'remote-cert-tls server',
        # ServerCertGet supplies the leaf, not its issuing CA. A signed leaf
        # used as --ca may fail chain verification. OpenVPN 2.6+ pins the leaf.
        # Certificate renewal requires a refreshed authenticated profile.
        'peer-fingerprint ' + certificate_fingerprint(config.ca_pem),
        # Drop server-pushed routes/DNS and reject external scripts; service
        # generates only explicit split routes from the enrolled profile.
        'route-nopull', 'script-security 0', 'auth-nocache', *route_lines,
        *(['management-query-passwords'] if management_credentials else
          ['<auth-user-pass>', config.login, config.password, '</auth-user-pass>']), '',
    ])
