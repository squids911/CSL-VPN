"""IPAM: выдача адресов внутри подсети сети."""
from __future__ import annotations

import ipaddress
from typing import Iterable


class IPAMError(ValueError):
    pass


def parse_cidr(cidr: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:  # pragma: no cover - defensive
        raise IPAMError(f"Некорректная подсеть: {cidr}") from exc
    if net.version != 4:
        raise IPAMError("Поддерживается только IPv4")
    if net.prefixlen > 29:
        raise IPAMError("Слишком маленькая подсеть (минимум /29)")
    return net


def gateway_for(cidr: str) -> str:
    net = parse_cidr(cidr)
    return str(net.network_address + 1)


def host_capacity(cidr: str) -> int:
    net = parse_cidr(cidr)
    return max(net.num_addresses - 3, 0)  # network + gateway + broadcast


def allocate(
    cidr: str,
    used: Iterable[str],
    gateway: str | None = None,
    requested: str | None = None,
) -> str:
    """Выдаёт свободный адрес. Если requested задан и свободен — возвращает его."""
    net = parse_cidr(cidr)
    gw = ipaddress.ip_address(gateway) if gateway else ipaddress.ip_address(gateway_for(cidr))
    used_set = {str(ipaddress.ip_address(u)) for u in used if u}

    if requested:
        try:
            cand = ipaddress.ip_address(requested)
        except ValueError as exc:
            raise IPAMError(f"Некорректный IP: {requested}") from exc
        if cand not in net:
            raise IPAMError(f"IP {requested} вне подсети {cidr}")
        if cand in {net.network_address, net.broadcast_address, gw}:
            raise IPAMError(f"IP {requested} зарезервирован")
        if str(cand) in used_set:
            raise IPAMError(f"IP {requested} уже занят")
        return str(cand)

    for host in net.hosts():
        if host == gw:
            continue
        if str(host) in used_set:
            continue
        return str(host)
    raise IPAMError(f"В подсети {cidr} закончились свободные адреса")


def validate_network_cidr(cidr: str) -> ipaddress.IPv4Network:
    return parse_cidr(cidr)


def overlaps(a: str, b: str) -> bool:
    return parse_cidr(a).overlaps(parse_cidr(b))
