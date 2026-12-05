"""Strict parser for the server-issued SSTP profile; no system mutations."""
from dataclasses import dataclass, field

from .service_l2tp_config import validated_routes
from .service_wireguard import _endpoint


@dataclass(frozen=True)
class SstpConfig:
    server: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    routes: tuple[str, ...]


def _credential(value):
    if (type(value) is not str or not value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
            or value == '*' * 16):
        raise ValueError('invalid SSTP credential')
    try:
        if len(value.encode('utf-16-le', errors='strict')) // 2 > 256: raise ValueError()
    except (ValueError, UnicodeError):
        raise ValueError('invalid SSTP credential') from None


def validate_sstp_config(config):
    if type(config) is not SstpConfig: raise ValueError('invalid SSTP config')
    if type(config.server) is not str or len(config.server) > 128 or _endpoint(config.server) != config.server:
        raise ValueError('invalid SSTP server')
    # Scope is deliberately IPv4/hostname: RAS PBK handling of bracketed IPv6
    # with an explicit port is not established by the current Windows test.
    if config.server.startswith('['): raise ValueError('unsupported SSTP server')
    _credential(config.username)
    _credential(config.password)
    import ipaddress
    if type(config.routes) is not tuple or not 1 <= len(config.routes) <= 64:
        raise ValueError('invalid SSTP routes')
    for item in config.routes:
        try:
            route = ipaddress.ip_network(item, strict=True)
            if route.version != 4 or route.prefixlen == 0 or str(route) != item: raise ValueError()
        except (TypeError, ValueError):
            raise ValueError('invalid SSTP routes') from None


def parse_sstp_config(profile):
    if not profile.enrolled or profile.protocol != 'softether-sstp' or profile.office_mode:
        raise ValueError('invalid SSTP profile')
    try: text = profile.configs['softether-sstp']['config']
    except (KeyError, TypeError): raise ValueError('missing SSTP profile') from None
    if type(text) is not str or not text or len(text) > 65536 or '\x00' in text:
        raise ValueError('invalid SSTP profile')
    values, section = {}, False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')): continue
        if line.startswith('['):
            if line.lower() != '[sstp]' or section: raise ValueError('invalid SSTP section')
            section = True
            continue
        if not section or '=' not in line: raise ValueError('invalid SSTP directive')
        key, value = (part.strip() for part in line.split('=', 1))
        key = key.lower()
        if key not in {'server', 'username', 'password', 'authtype', 'tlsverify', 'hub'} or key in values:
            raise ValueError('invalid SSTP directive')
        if not value or len(value) > 260 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError('invalid SSTP value')
        values[key] = value
    if not {'server', 'username', 'password', 'hub', 'tlsverify'} <= values.keys():
        raise ValueError('incomplete SSTP profile')
    if values['tlsverify'] != '1' or values.get('authtype', 'MSCHAPv2').lower() != 'mschapv2':
        raise ValueError('invalid SSTP security')
    if '@' in values['username'] or '@' in values['hub']:
        raise ValueError('invalid SSTP identity')
    config = SstpConfig(values['server'], values['username'] + '@' + values['hub'],
                        values['password'], validated_routes(profile))
    validate_sstp_config(config)
    return config
