"""IPAM: выдача адресов внутри подсети сети.

Подсеть сети делится на две половины, если в сети включены протоколы SoftEther
(SSTP / L2TP / OpenVPN / SoftEther UDP):

    10.93.0.0/24
      ├── 10.93.0.0/25   шлюз 10.93.0.1 + участники WireGuard (vpn_ip)
      └── 10.93.0.128/25 TAP 10.93.0.129 + пул DHCP клиентов SoftEther,
                        виртуальный хост SecureNAT 10.93.0.254

Так у каждого сегмента свой шлюз в ядре (csl<N> и tap_csl<N>), маршрутизация
между ними — обычная, без NAT. Адреса SoftEther-клиентов выдаёт DHCP хаба,
поэтому они не совпадают с vpn_ip участника.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable


class IPAMError(ValueError):
    pass


# Минимальный размер подсети, которую можно разделить на две половины так,
# чтобы в верхней осталось место под TAP, пул DHCP и виртуальный хост.
MIN_SPLIT_PREFIX = 28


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


@dataclass(frozen=True)
class HubPlan:
    """Разделение подсети сети между WireGuard и SoftEther."""

    wg_net: ipaddress.IPv4Network  # нижняя половина: шлюз и участники WireGuard
    hub_net: ipaddress.IPv4Network  # верхняя половина: TAP и клиенты SoftEther
    tap_ip: str  # адрес TAP-интерфейса — шлюз для клиентов SoftEther
    host_ip: str  # виртуальный хост SecureNAT (DHCP-сервер)
    pool_start: str  # начало пула DHCP
    pool_end: str  # конец пула DHCP

    @property
    def mask(self) -> str:
        return str(self.hub_net.netmask)

    @property
    def prefixlen(self) -> int:
        return self.hub_net.prefixlen


def hub_plan(cidr: str) -> HubPlan | None:
    """План разделения подсети для SoftEther. None — подсеть слишком мала."""
    net = parse_cidr(cidr)
    if net.prefixlen > MIN_SPLIT_PREFIX:
        return None
    halves = list(net.subnets(new_prefix=net.prefixlen + 1))
    wg_net, hub_net = halves[0], halves[1]
    tap = hub_net.network_address + 1
    host = hub_net.broadcast_address - 1
    if int(host) - int(tap) < 2:  # pragma: no cover - для /28 и шире места всегда хватает
        return None
    return HubPlan(
        wg_net=wg_net,
        hub_net=hub_net,
        tap_ip=str(tap),
        host_ip=str(host),
        pool_start=str(tap + 1),
        pool_end=str(host - 1),
    )


def host_capacity(cidr: str, softether: bool = False) -> int:
    """Сколько адресов можно выдать участникам.

    softether=True — в сети включены протоколы SoftEther, и участникам
    WireGuard доступна только нижняя половина подсети.
    """
    net = parse_cidr(cidr)
    if softether:
        plan = hub_plan(cidr)
        if plan is not None:
            net = plan.wg_net
    return max(net.num_addresses - 3, 0)  # network + gateway + broadcast


def allocate(
    cidr: str,
    used: Iterable[str],
    gateway: str | None = None,
    requested: str | None = None,
    pool: str | None = None,
) -> str:
    """Выдаёт свободный адрес. Если requested задан и свободен — возвращает его.

    pool — подсеть, из которой разрешено выдавать адреса (для сетей с
    SoftEther это нижняя половина; см. hub_plan).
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
