"""User-initiated, unprivileged single-target TCP reachability check.

This is not a VPN validation: Windows chooses the route, and successful TCP
connect says nothing about application authentication or traffic through VPN.
No DNS lookup, subnet scanning, retries, data transmission or logging occurs.
"""
from __future__ import annotations

import ipaddress
import socket

_PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in
                          ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def parse_target(host, port):
    """Accept one literal RFC1918 address and a decimal TCP port."""
    if type(host) is not str or len(host) > 15 or type(port) is not str or len(port) > 5:
        raise ValueError('Укажите частный IPv4-адрес и TCP-порт.')
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        raise ValueError('Укажите частный IPv4-адрес и TCP-порт.') from None
    if not any(ip in n for n in _PRIVATE_NETWORKS):
        raise ValueError('Разрешены только частные IPv4-адреса.')
    if not port.isascii() or not port.isdecimal():
        raise ValueError('Укажите TCP-порт от 1 до 65535.')
    number = int(port)
    if not 1 <= number <= 65535:
        raise ValueError('Укажите TCP-порт от 1 до 65535.')
    return str(ip), number


def check_tcp_resource(host, port, *, _socket_factory=socket.socket):
    """Connect once; return a fixed result, never addresses or exception text."""
    address, number = parse_target(host, port)
    try:
        with _socket_factory(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(3.0)
            sock.connect((address, number))
        return 'open'
    except (TimeoutError, socket.timeout):
        return 'timeout'
    except OSError:
        return 'unreachable'
