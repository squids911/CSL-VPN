"""Strict private request parsing for a future local HOME RAS control pipe.

No Windows APIs, networking or credential persistence occur here. This module
is not connected to a pipe or service; parsing a request does not authorize a
real test. Python strings/JSON buffers may remain in process memory.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from types import SimpleNamespace

from .service_l2tp_config import parse_l2tp_config
from .service_protocol import MAX_MESSAGE

_PRIVATE = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
_FIELDS = frozenset(('version', 'method', 'server', 'username', 'password', 'psk', 'network_cidr', 'vpn_ip'))


@dataclass(frozen=True)
class StartRequest:
    server: str = field(repr=False)
    username: str = field(repr=False)
    password: str = field(repr=False)
    psk: str = field(repr=False)
    network_cidr: str = field(repr=False)
    vpn_ip: str = field(repr=False)

    def profile(self):
        # Credentials remain in memory only; never use this on a command line,
        # in a public CI input, in a persistent journal, or in logs.
        text = ('[L2TP]\nServer=' + self.server + '\nUsername=' + self.username
                + '\nPassword=' + self.password + '\nPreSharedKey=' + self.psk
                + '\nAuthType=MSCHAPv2\n')
        return SimpleNamespace(enrolled=True, protocol='softether-l2tp', office_mode=False,
            configs={'softether-l2tp': {'config': text}}, vpn_ip=self.vpn_ip,
            network_cidr=self.network_cidr, extra_routes='')


def _object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate field')
        out[key] = value
    return out


def _line(value):
    if (type(value) is not str or not value or len(value) > 256 or value.strip() != value
            or value.splitlines() != [value]
            or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value)):
        raise ValueError('invalid request')
    return value


def parse_request(raw):
    """Parse a bounded one-shot request, without including input in errors."""
    if type(raw) is not bytes or not raw or len(raw) > MAX_MESSAGE:
        raise ValueError('invalid request')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_object,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid constant')))
        if (type(value) is not dict or type(value.get('version')) is not int
                or value['version'] != 1 or type(value.get('method')) is not str):
            raise ValueError('invalid request')
        method = value['method']
        if method in ('status', 'stop'):
            if set(value) != {'version', 'method'}: raise ValueError('invalid request')
            return method, None
        if method != 'start' or set(value) != _FIELDS:
            raise ValueError('invalid request')
        request = StartRequest(*(_line(value[key]) for key in (
            'server', 'username', 'password', 'psk', 'network_cidr', 'vpn_ip')))
        network = ipaddress.ip_network(request.network_cidr, strict=True)
        address = ipaddress.ip_address(request.vpn_ip)
        if (network.version != 4 or address.version != 4 or not 16 <= network.prefixlen <= 30
                or not any(network.subnet_of(parent) for parent in _PRIVATE)
                or address not in network or address in (network.network_address, network.broadcast_address)
                or str(network) != request.network_cidr or str(address) != request.vpn_ip):
            raise ValueError('invalid request')
        parse_l2tp_config(request.profile())
        return method, request
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, AttributeError):
        raise ValueError('invalid HOME RAS request') from None
