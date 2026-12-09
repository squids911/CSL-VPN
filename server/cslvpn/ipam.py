"""IPAM: выдача адресов внутри подсети сети.

В продукте один транспорт — WireGuard, поэтому вся подсеть сети принадлежит
участникам: шлюз — первый адрес, дальше свободные адреса для устройств.

    10.93.0.0/24 → шлюз 10.93.0.1, участники 10.93.0.2…10.93.0.254
"""
from __future__ import annotations

import ipaddress
from typing import Iterable


class IPAMError(ValueError):
    pass


# Минимальный размер подсети, которую можно разделить на две половины так,
# чтобы в верхней осталось место под TAP, пул DHCP и виртуальный хост.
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
    """Сколько адресов можно выдать участникам (network + gateway + broadcast)."""
    net = parse_cidr(cidr)
    return max(net.num_addresses - 3, 0)


def allocate(
    cidr: str,
    used: Iterable[str],
    gateway: str | None = None,
    requested: str | None = None,
    pool: str | None = None,
) -> str:
    """Выдаёт свободный адрес. Если requested задан и свободен — возвращает его.

    pool — необязательное ограничение: подсеть, из которой разрешено выдавать
    адреса (нужно для импорта старых конфигураций, по умолчанию — вся сеть).
    """
    net = parse_cidr(cidr)
    gw = ipaddress.ip_address(gateway) if gateway else ipaddress.ip_address(gateway_for(cidr))
    alloc_net = parse_cidr(pool) if pool else net
    used_set = {str(ipaddress.ip_address(u)) for u in used if u}

    if requested:
        try:
            cand = ipaddress.ip_address(requested)
        except ValueError as exc:
            raise IPAMError(f"Некорректный IP: {requested}") from exc
        if cand not in net:
            raise IPAMError(f"IP {requested} вне подсети {cidr}")
        if cand not in alloc_net:
            raise IPAMError(
                f"IP {requested} вне диапазона участников {alloc_net}: "
                f"верхняя половина подсети {cidr} выделена клиентам SoftEther"
            )
        if cand in {net.network_address, net.broadcast_address, gw}:
            raise IPAMError(f"IP {requested} зарезервирован")
        if str(cand) in used_set:
            raise IPAMError(f"IP {requested} уже занят")
        return str(cand)

    for host in alloc_net.hosts():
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
