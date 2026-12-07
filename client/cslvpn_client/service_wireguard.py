"""Validation primitives for a future LocalSystem WireGuard backend.

Never pass server-provided text straight to a privileged tunnel tool: reject
hooks and unknown directives, validate all values, and rebuild a canonical
configuration. This module itself does not create files or run commands.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re

from .office import office_wireguard_config

_MAX_CONFIG = 256 * 1024
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z', re.IGNORECASE)
_INTERFACE_KEYS = {'privatekey': 'PrivateKey', 'address': 'Address', 'dns': 'DNS', 'mtu': 'MTU'}
_PEER_KEYS = {'publickey': 'PublicKey', 'presharedkey': 'PresharedKey', 'allowedips': 'AllowedIPs',
              'endpoint': 'Endpoint', 'persistentkeepalive': 'PersistentKeepalive'}


def _key(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('invalid WireGuard key') from None
    if len(raw) != 32 or base64.b64encode(raw).decode('ascii') != value:
        raise ValueError('invalid WireGuard key')
    return value


def _endpoint(value):
    if len(value) > 260 or not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError('invalid WireGuard endpoint')
    if value.startswith('['):
        host, sep, port = value[1:].partition(']:')
        try:
            if not sep or ipaddress.ip_address(host).version != 6:
                raise ValueError()
        except ValueError:
            raise ValueError('invalid WireGuard endpoint') from None
        rendered = f'[{host}]'
    else:
        host, sep, port = value.rpartition(':')
        if not sep or ':' in host:
            raise ValueError('invalid WireGuard endpoint')
        try:
            address = ipaddress.ip_address(host)
            if address.version != 4:
                raise ValueError()
        except ValueError:
            labels = host.split('.')
            if not host or len(host) > 253 or any(not _LABEL.fullmatch(label) for label in labels):
                raise ValueError('invalid WireGuard endpoint') from None
        rendered = host
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError('invalid WireGuard endpoint')
    return f'{rendered}:{int(port)}'


def _list(value, parse, limit=64):
    parts = [part.strip() for part in value.split(',')]
    if not parts or len(parts) > limit or any(not part for part in parts):
        raise ValueError('invalid WireGuard list')
    try:
        result = [parse(part) for part in parts]
    except (TypeError, ValueError):
        raise ValueError('invalid WireGuard list') from None
    if len(set(map(str, result))) != len(result):
        raise ValueError('duplicate WireGuard list entry')
    return result


def safe_wireguard_config(text, *, vpn_ip, network_cidr, office_mode=False, office_host=''):
    """Return a validated, canonical single-peer split-tunnel configuration.

    VPN address must match the enrolled profile. No commands, arbitrary paths,
    duplicate directives, default routes, or additional peers are accepted.
    """
    if (type(text) is not str or not text or len(text) > _MAX_CONFIG or '\x00' in text
            or type(office_mode) is not bool):
        raise ValueError('invalid WireGuard configuration')
    try:
        address = ipaddress.ip_address(vpn_ip)
        network = ipaddress.ip_network(network_cidr, strict=False)
        if address not in network:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('invalid enrolled network') from None
    sections = {'interface': {}, 'peer': {}}
    section = None
    seen_sections = set()
    for line in text.splitlines():
        if len(line) > 4096:
            raise ValueError('invalid WireGuard configuration')
        line = line.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].lower()
            if section not in sections or section in seen_sections:
                raise ValueError('invalid WireGuard section')
            seen_sections.add(section)
            continue
        if section is None or '=' not in line:
            raise ValueError('invalid WireGuard directive')
        key, value = (part.strip() for part in line.split('=', 1))
        key = key.lower()
        allowed = _INTERFACE_KEYS if section == 'interface' else _PEER_KEYS
        if key not in allowed or key in sections[section] or not value:
            raise ValueError('invalid WireGuard directive')
        sections[section][key] = value
    interface, peer = sections['interface'], sections['peer']
    if (seen_sections != {'interface', 'peer'} or not {'privatekey', 'address'} <= interface.keys()
            or not {'publickey', 'allowedips', 'endpoint'} <= peer.keys()):
        raise ValueError('incomplete WireGuard configuration')
    _key(interface['privatekey'])
    _key(peer['publickey'])
    if 'presharedkey' in peer:
        _key(peer['presharedkey'])
    addresses = _list(interface['address'], ipaddress.ip_interface, limit=8)
    if len(addresses) != 1 or addresses[0].ip != address:
        raise ValueError('WireGuard address differs from enrollment')
    interface['address'] = ', '.join(map(str, addresses))
    if 'dns' in interface:
        interface['dns'] = ', '.join(map(str, _list(interface['dns'], ipaddress.ip_address, limit=8)))
    if 'mtu' in interface:
        value = interface['mtu']
        if not value.isascii() or not value.isdecimal() or not 576 <= int(value) <= 9000:
            raise ValueError('invalid WireGuard MTU')
        interface['mtu'] = str(int(value))
    routes = _list(peer['allowedips'], lambda value: ipaddress.ip_network(value, strict=False))
    if any(route.prefixlen == 0 for route in routes) or not any(network.subnet_of(route) for route in routes if route.version == network.version):
        raise ValueError('invalid WireGuard routes')
    peer['allowedips'] = ', '.join(map(str, routes))
    peer['endpoint'] = _endpoint(peer['endpoint'])
    if 'persistentkeepalive' in peer:
        value = peer['persistentkeepalive']
        if not value.isascii() or not value.isdecimal() or not 0 <= int(value) <= 65535:
            raise ValueError('invalid WireGuard keepalive')
        peer['persistentkeepalive'] = str(int(value))
    lines = ['[Interface]']
    lines += [f'{_INTERFACE_KEYS[key]} = {value}' for key, value in interface.items()]
    lines += ['', '[Peer]']
    lines += [f'{_PEER_KEYS[key]} = {value}' for key, value in peer.items()]
    checked = '\n'.join(lines) + '\n'
    return office_wireguard_config(checked, office_host, str(network), str(address)) if office_mode else checked


def auto_wireguard_configs(text, *, vpn_ip, network_cidr, office_host):
    """Build both validated variants for an experimental automatic policy.

    The returned configurations contain keys: never log or expose them. No
    changes are made to the saved server profile. Both variants must validate
    before either is used; this function does not manage or start a tunnel.
    """
    if type(office_host) is not str:
        raise ValueError('invalid office address')
    public = safe_wireguard_config(text, vpn_ip=vpn_ip, network_cidr=network_cidr)
    office = office_wireguard_config(public, office_host, network_cidr, vpn_ip)
    return public, office
