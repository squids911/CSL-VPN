"""Правила netfilter для VPN-интерфейсов CSL-VPN.

Правила живут в собственных цепочках, чтобы не затрагивать ufw и ручные
правила администратора:

  * filter/CSLVPN-FWD  — пересылка VPN↔VPN и VPN↔LAN (подключается в начало FORWARD);
  * nat/CSLVPN-POST    — masquerade VPN→LAN (подключается в начало POSTROUTING).

Содержимое цепочек полностью пересобирается при каждом запуске reconciler
(cslvpn-wg-sync) из списка активных сетей, поэтому лишних правил не накапливается.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass

log = logging.getLogger("cslvpn.netfilter")

FORWARD_CHAIN = "CSLVPN-FWD"
NAT_CHAIN = "CSLVPN-POST"

_IFACE_RE = re.compile(r"[A-Za-z0-9._-]{1,15}")


class NetfilterError(RuntimeError):
    pass


@dataclass(frozen=True)
class VpnSegment:
    """VPN-интерфейс сети: WireGuard (csl<N>) или TAP-мост хаба (tap_csl<N>)."""

    iface: str
    cidr: str
    allow_lan: bool = False
    allow_internet: bool = False


def _check_iface(name: str) -> str:
    if not _IFACE_RE.fullmatch(name or ""):
        raise ValueError(f"Недопустимое имя интерфейса: {name!r}")
    return name


def _check_net(cidr: str) -> str:
    return str(ipaddress.ip_network(cidr, strict=False))


def render_rules(
    segments: list[VpnSegment],
    *,
    lan_nets: list[str],
    wan_iface: str,
    lan_nat: bool,
    exit: list[str] | None = None,
) -> tuple[str, str]:
    """Текст правил для iptables-restore --noflush: (filter, nat).

    Пустая цепочка nat (нет ни masquerade для LAN, ни выхода в интернет)
    означает, что цепочку CSLVPN-POST нужно удалить.
    """
    wan = _check_iface(wan_iface)
    lans = [_check_net(c) for c in lan_nets]
    segs = [(s, _check_net(s.cidr)) for s in segments]
    for s, _ in segs:
        _check_iface(s.iface)

    fwd = [
        "*filter",
        f":{FORWARD_CHAIN} - [0:0]",
        f"-F {FORWARD_CHAIN}",
        f"-A {FORWARD_CHAIN} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    ]
    # VPN ↔ VPN: участники одной сети через разные протоколы и разные сети
    for src, _ in segs:
        for dst, _ in segs:
            fwd.append(f"-A {FORWARD_CHAIN} -i {src.iface} -o {dst.iface} -j ACCEPT")
    # Правила masquerade зависят только от подсети сети, а не от интерфейса:
    # у csl<N> и tap_csl<N> одной сети они совпали бы — убираем дубликаты.
    nat_rules: list[str] = []
    for seg, net in segs:
        if seg.allow_lan:
            for lan in lans:
                fwd.append(f"-A {FORWARD_CHAIN} -i {seg.iface} -o {wan} -d {lan} -j ACCEPT")
                fwd.append(f"-A {FORWARD_CHAIN} -i {wan} -o {seg.iface} -s {lan} -j ACCEPT")
                if lan_nat:
                    # Без маршрута на шлюзе LAN обратный трафик не доходит:
                    # подменяем адрес источника адресом внешнего интерфейса.
                    nat_rules.append(f"-A {NAT_CHAIN} -s {net} -o {wan} -d {lan} -j MASQUERADE")
        if seg.allow_internet:
            fwd.append(f"-A {FORWARD_CHAIN} -i {seg.iface} -o {wan} -s {net} -j ACCEPT")
            fwd.append(f"-A {FORWARD_CHAIN} -i {wan} -o {seg.iface} -d {net} -j ACCEPT")
            nat_rules.append(f"-A {NAT_CHAIN} -s {net} -o {wan} -j MASQUERADE")
    # Всё, что не разрешено выше и касается VPN-интерфейса, отбрасываем сами —
    # независимо от политики FORWARD (ufw может быть выключен или перезагружен).
    # Узлы выхода в интернет: подсети, которым разрешён NAT на внешний интерфейс.
    # Правила идут ДО итогового DROP, иначе трафик в 0.0.0.0/0 будет отброшен.
    exit_networks = [_check_net(c) for c in (exit or [])]
    for net in exit_networks:
        fwd.append(f"-A {FORWARD_CHAIN} -s {net} -o {wan} -j ACCEPT")
        fwd.append(f"-A {FORWARD_CHAIN} -d {net} -i {wan} -j ACCEPT")
        nat_rules.append(f"-A {NAT_CHAIN} -s {net} -o {wan} -j MASQUERADE")
    for seg, _ in segs:
        fwd.append(f"-A {FORWARD_CHAIN} -i {seg.iface} -j DROP")
        fwd.append(f"-A {FORWARD_CHAIN} -o {seg.iface} -j DROP")
    fwd.append("COMMIT")
    nat = ["*nat", f":{NAT_CHAIN} - [0:0]", f"-F {NAT_CHAIN}",
           *dict.fromkeys(nat_rules), "COMMIT"]
    return "\n".join(fwd) + "\n", "\n".join(nat) + "\n"


def default_route_iface() -> str:
    """Интерфейс маршрута по умолчанию (через него VPN выходит в LAN/интернет)."""
    res = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True)
    m = re.search(r"default\s+via\s+\S+\s+dev\s+(\S+)", res.stdout or "")
    return m.group(1) if m else ""


def _iptables(*args: str, table: str = "filter") -> subprocess.CompletedProcess:
    return subprocess.run(["iptables", "-w", "-t", table, *args], capture_output=True, text=True)


def _restore(text: str) -> None:
    res = subprocess.run(["iptables-restore", "--noflush"], input=text,
                         capture_output=True, text=True)
    if res.returncode != 0:
        raise NetfilterError(f"iptables-restore: {res.stderr.strip()}")


def _ensure_hook(table: str, chain: str, target: str) -> None:
    if _iptables("-C", chain, "-j", target, table=table).returncode != 0:
        res = _iptables("-I", chain, "1", "-j", target, table=table)
        if res.returncode != 0:
            raise NetfilterError(f"iptables -I {chain}: {res.stderr.strip()}")


def _remove_chain(table: str, chain: str, hook: str) -> None:
    while _iptables("-D", hook, "-j", chain, table=table).returncode == 0:
        pass
    _iptables("-F", chain, table=table)
    _iptables("-X", chain, table=table)


def enable_forwarding() -> bool:
    """Включает пересылку IPv4 в ядре. True — если значение менялось."""
    try:
        with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as fh:
            if fh.read().strip() == "1":
                return False
        with open("/proc/sys/net/ipv4/ip_forward", "w", encoding="ascii") as fh:
            fh.write("1\n")
    except OSError as exc:
        raise NetfilterError(f"не удалось включить ip_forward: {exc}") from exc
    return True


def apply_rules(
    segments: list[VpnSegment],
    *,
    lan_nets: list[str],
    wan_iface: str,
    lan_nat: bool,
    exit: list[str] | None = None,
) -> None:
    """Применяет правила. Требует root и iptables."""
    if os.geteuid() != 0:
        raise NetfilterError("правила netfilter может применять только root")
    if not shutil.which("iptables") or not shutil.which("iptables-restore"):
        raise NetfilterError("iptables не установлен: пересылка между VPN и LAN не настроена")
    filter_text, nat_text = render_rules(segments, lan_nets=lan_nets, wan_iface=wan_iface,
                                         lan_nat=lan_nat, exit=exit)
    _restore(filter_text)
    _ensure_hook("filter", "FORWARD", FORWARD_CHAIN)
    if any(line.startswith("-A ") for line in nat_text.splitlines()):
        _restore(nat_text)
        _ensure_hook("nat", "POSTROUTING", NAT_CHAIN)
    else:
        _remove_chain("nat", NAT_CHAIN, "POSTROUTING")
    enable_forwarding()
