"""Strict parsing of server-issued L2TP profiles for a future SYSTEM backend.

Only structured values are returned; this module never creates a VPN or
executes commands. Credentials must be passed to Windows RAS APIs in memory,
not on a command line or embedded in a PowerShell script.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .service_wireguard import _endpoint


@dataclass(frozen=True)
class L2tpConfig:
    host: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    psk: str = field(repr=False)
    routes: tuple[str, ...]


def parse_l2tp_config(profile):
    if not profile.enrolled or profile.protocol not in ('l2tp-ipsec', 'softether-l2tp'):
        raise ValueError('invalid L2TP profile')
    if profile.office_mode:
        raise ValueError('office mode is not supported for L2TP')
    try:
        text = profile.configs[profile.protocol]['config']
    except (KeyError, TypeError):
        raise ValueError('missing L2TP profile') from None
    if type(text) is not str or not text or len(text) > 65536 or '\x00' in text:
        raise ValueError('invalid L2TP profile')
    values, section = {}, False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')): continue
        if line.startswith('['):
            if line.lower() != '[l2tp]' or section: raise ValueError('invalid L2TP section')
            section = True
            continue
        if not section or '=' not in line: raise ValueError('invalid L2TP directive')
        key, value = (part.strip() for part in line.split('=', 1))
        key = key.lower()
        if key not in {'server', 'username', 'password', 'presharedkey', 'authtype', 'encryption', 'hub'} or key in values:
            raise ValueError('invalid L2TP directive')
        if not value or len(value) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError('invalid L2TP value')
        values[key] = value
    if not {'server', 'username', 'password', 'presharedkey'} <= values.keys():
        raise ValueError('incomplete L2TP profile')
    if values.get('authtype', 'MSCHAPv2').lower() != 'mschapv2':
        raise ValueError('invalid L2TP authentication')
    if values.get('encryption', 'yes').lower() != 'yes':
        raise ValueError('invalid L2TP encryption')
    host = values['server']
    if len(host) > 128 or ':' in host or _endpoint(host + ':1') != host + ':1':
        raise ValueError('invalid L2TP server')
    # Windows RAS field lengths count UTF-16 units, not Unicode characters.
    # Sixteen asterisks are the documented saved-password handle, not a
    # literal password or PSK, so accepting them could reuse stale secrets.
    for key in ('username', 'password', 'presharedkey'):
        try:
            too_long = len(values[key].encode('utf-16-le', errors='strict')) // 2 > 256
        except UnicodeError:
            raise ValueError('invalid L2TP credential') from None
        if too_long or (key != 'username' and values[key] == '*' * 16):
            raise ValueError('invalid L2TP credential')
    routes = validated_routes(profile)
    return L2tpConfig(host, values['username'], values['password'], values['presharedkey'],
                      routes)


def validated_routes(profile):
    """Validated IPv4 split routes shared by service RAS protocols."""
    try:
        network = ipaddress.ip_network(profile.network_cidr, strict=False)
        vpn_ip = ipaddress.ip_address(profile.vpn_ip)
        if network.version != 4 or vpn_ip not in network or network.prefixlen == 0:
            raise ValueError()
        routes = [network]
        if type(profile.extra_routes) is not str: raise ValueError()
        for part in profile.extra_routes.split(','):
            if not part.strip(): continue
            route = ipaddress.ip_network(part.strip(), strict=False)
            if route.version != 4 or route.prefixlen == 0: raise ValueError()
            if route not in routes: routes.append(route)
        if len(routes) > 64: raise ValueError()
    except (ValueError, TypeError):
        raise ValueError('invalid L2TP routes') from None
    return tuple(map(str, routes))
