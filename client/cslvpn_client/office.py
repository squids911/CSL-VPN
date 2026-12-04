"""Локальная точка входа VPN для клиента, находящегося в офисной сети.

Серверный профиль остаётся неизменным. При подключении удаляем из маршрутов VPN
локальный сегмент, содержащий внутренний адрес сервера, чтобы не направить
сетевой адаптер к собственному endpoint через неработающий туннель.
"""
from __future__ import annotations

import ipaddress

_PRIVATE = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def office_address(value: str) -> ipaddress.IPv4Address:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("Укажите внутренний IPv4-адрес сервера, например 10.254.100.252") from exc
    if not isinstance(address, ipaddress.IPv4Address) or not any(address in net for net in _PRIVATE):
        raise ValueError("В режиме офиса нужен частный IPv4-адрес сервера")
    return address


def filter_office_routes(routes: list[str], address: ipaddress.IPv4Address,
                         vpn_cidr: str = "", vpn_ip: str = "") -> list[str]:
    try:
        protected = ipaddress.ip_network(vpn_cidr, strict=False) if vpn_cidr else None
        client = ipaddress.ip_address(vpn_ip) if vpn_ip else None
    except ValueError as exc:
        raise ValueError("Некорректный адрес или подсеть VPN в профиле") from exc
    result = []
    for item in routes:
        try:
            route = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"Некорректный маршрут VPN: {item}") from exc
        if route.version == 4 and address in route:
            if route.prefixlen < 24:
                raise ValueError("Режим офиса не может безопасно исключить широкий маршрут "
                                 f"{route}; разбейте его на более узкие маршруты")
            if (protected is not None and protected.version == 4 and route.overlaps(protected)) or (
                client is not None and client.version == 4 and client in route
            ):
                raise ValueError("Подсеть VPN пересекается с локальным адресом сервера; "
                                 "нужна непересекающаяся подсеть VPN")
            continue
        result.append(item.strip())
    return result


def office_wireguard_config(config: str, host: str, vpn_cidr: str = "",
                            vpn_ip: str = "") -> str:
    address = office_address(host)
    lines = config.splitlines()
    if sum(line.strip().lower() == "[peer]" for line in lines) != 1:
        raise ValueError("Режим офиса поддерживает профиль WireGuard с одним сервером")
    in_peer = False
    endpoints = allowed = 0
    for i, line in enumerate(lines):
        text = line.strip()
        if text.startswith("[") and text.endswith("]"):
            in_peer = text.lower() == "[peer]"
            continue
        if not in_peer or "=" not in text or text.startswith(("#", ";")):
            continue
        key, value = (part.strip() for part in text.split("=", 1))
        if key.lower() == "endpoint":
            endpoints += 1
            _, sep, port = value.rpartition(":")
            if not sep or not port.isdigit() or not 1 <= int(port) <= 65535:
                raise ValueError("В профиле WireGuard отсутствует корректный порт сервера")
            lines[i] = f"Endpoint = {address}:{port}"
        elif key.lower() == "allowedips":
            allowed += 1
            routes = filter_office_routes(value.split(","), address, vpn_cidr, vpn_ip)
            if not routes:
                raise ValueError("В режиме офиса не осталось маршрутов VPN")
            lines[i] = "AllowedIPs = " + ", ".join(routes)
    if endpoints != 1 or allowed != 1:
        raise ValueError("В профиле WireGuard нужен один Endpoint и один AllowedIPs")
    return "\n".join(lines) + "\n"
