"""Применение серверных конфигураций ко всем сетям (WireGuard + SoftEther + firewall).

Запускается по таймеру systemd (cslvpn-wg-sync.timer) и вручную:
    python -m cslvpn.sync_wireguard [--dry-run]

Поведение:
  * для каждой активной сети рендерит <iface>.conf из БД;
  * в режиме real выполняет `wg syncconf` (без разрыва существующих сессий),
    при отсутствии интерфейса — `wg-quick up`;
  * собирает статистику пиров и обновляет статусы устройств в БД;
  * приводит SoftEther в соответствие с БД: хабы, мосты на TAP, адреса TAP,
    SecureNAT/DHCP, пользователи, TCP-листенер SSTP, L2TP/IPsec, сертификат;
  * пересобирает правила пересылки (VPN↔VPN, VPN↔LAN) в цепочках CSLVPN-*.

Всё, что требует root (wg, vpncmd, ip, iptables), выполняется здесь — панель
работает от сервисного пользователя и только формирует конфигурацию.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import case, or_, select, update
from sqlalchemy.orm import Session

from . import ipam, netfilter
from .config import settings
from .db import SessionLocal
from .models import Listener, Member, Network
from .protocols import (
    PSK_RE,
    SOFTETHER_PROTOCOLS,
    ProtocolError,
    SoftEtherAdapter,
    WireGuardAdapter,
    _align_owner,
    _vpncmd,
    apply_server_config,
    se_configure_ipsec,
    se_delete_listener,
    se_ensure_listener,
    se_install_certificate,
    se_server_cert,
    cert_key_pair_ok,
)
from .service import default_hub_name, render_network_server_config, se_password_of

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("cslvpn.sync")

IKE_PORTS = {500, 4500}


# --------------------------------------------------------------------------- #
# WireGuard
# --------------------------------------------------------------------------- #
def sync_wireguard(db: Session, dry_run: bool = False) -> int:
    changed = 0
    for net in db.scalars(select(Network).where(Network.is_active.is_(True))):
        iface = f"{settings.wg_interface_prefix}{net.id}"
        try:
            render_network_server_config(db, net)
        except Exception as exc:  # noqa: BLE001
            log.error("%s: не удалось сформировать конфиг: %s", net.name, exc)
            continue
        if dry_run or settings.wg_mode != "real":
            log.info("%s: конфиг сформирован (%s)", net.name, iface)
            changed += 1
            continue
        adapter = WireGuardAdapter(iface, "real")
        conf = adapter.config_path
        if not conf.exists():
            continue
        try:
            ok, err = apply_server_config(iface, conf)
            if not ok:
                log.error("%s: %s", iface, err)
                continue
            log.info("%s: применено", iface)
            changed += 1
        except FileNotFoundError:
            log.error("wg(8) не установлен — пропускаю %s", iface)

        # обновление статистики
        stats = adapter.dump_peer_stats()
        if stats:
            peers = {m.wg_public_key: m for m in db.scalars(
                select(Member).where(Member.network_id == net.id)) if m.wg_public_key}
            for pub, st in stats.items():
                m = peers.get(pub)
                if not m or m.is_blocked:
                    continue
                values = {"rx_bytes": st["rx"], "tx_bytes": st["tx"]}
                if st["endpoint"]:
                    values["last_endpoint"] = st["endpoint"]
                if st["handshake"]:
                    handshake = datetime.fromtimestamp(st["handshake"], tz=timezone.utc)
                    # Atomic SQL conditions prevent an older WireGuard handshake
                    # from overwriting a more recent concurrent agent heartbeat.
                    newer_seen = or_(Member.last_seen_at.is_(None), Member.last_seen_at < handshake)
                    newer_handshake = or_(Member.last_handshake_at.is_(None),
                                          Member.last_handshake_at < handshake)
                    values.update(
                        last_handshake_at=case((newer_handshake, handshake),
                                               else_=Member.last_handshake_at),
                        last_seen_at=case((newer_seen, handshake), else_=Member.last_seen_at),
                        status=case((newer_seen, "online"), else_=Member.status),
                    )
                db.execute(update(Member).where(Member.id == m.id, Member.status != "blocked")
                           .values(**values), execution_options={"synchronize_session": False})
            db.commit()
    return changed


# --------------------------------------------------------------------------- #
# SoftEther
# --------------------------------------------------------------------------- #
def _state_path() -> Path:
    return settings.data_dir / "softether" / "reconciler.json"


def load_state() -> dict:
    try:
        return json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    path.chmod(0o600)
    _align_owner(path)


def _hub_of(net: Network, listeners: list[Listener]) -> str:
    for lst in listeners:
        hub = (lst.options or {}).get("hub")
        if hub:
            return str(hub)
    return default_hub_name(net.slug)


def _softether_plans(db: Session) -> list[tuple[Network, list[Listener], ipam.HubPlan]]:
    """Активные сети с включёнными протоколами SoftEther и их план адресов."""
    plans = []
    for net in db.scalars(select(Network).where(Network.is_active.is_(True)).order_by(Network.id)):
        listeners = [l for l in net.listeners if l.enabled and l.protocol in SOFTETHER_PROTOCOLS]
        if not listeners:
            continue
        plan = ipam.hub_plan(net.cidr)
        if plan is None:
            log.error("%s: подсеть %s слишком мала для SoftEther (нужна /%d или шире) — "
                      "протоколы SoftEther в этой сети работать не будут",
                      net.name, net.cidr, ipam.MIN_SPLIT_PREFIX)
            continue
        plans.append((net, listeners, plan))
    return plans


def udp_listening(ports: set[int]) -> bool:
    """Слушает ли узел указанные UDP-порты (ss -lunH)."""
    if not shutil.which("ss"):
        return True  # проверить нечем — не перезапускаем службу из-за этого
    res = subprocess.run(["ss", "-lunH"], capture_output=True, text=True)
    found = {int(m.group(1)) for m in re.finditer(r":(\d+)\s", res.stdout or "")}
    return ports <= found


def restart_softether(wait_ike: bool = True) -> bool:
    """Перезапускает службу SoftEther и ждёт сокетов IKE. True — если они поднялись.

    wait_ike=False — IPsec выключен, сокетов UDP 500/4500 не будет.
    """
    if not shutil.which("systemctl"):
        log.error("systemctl не найден — перезапустите SoftEther вручную")
        return False
    res = subprocess.run(["systemctl", "restart", "softether-vpnserver"],
                         capture_output=True, text=True)
    if res.returncode != 0:
        log.error("не удалось перезапустить softether-vpnserver: %s", res.stderr.strip())
        return False
    if not wait_ike:
        return True
    for _ in range(40):
        if udp_listening(IKE_PORTS):
            return True
        time.sleep(0.5)
    log.warning("SoftEther перезапущен, но UDP 500/4500 не слушают")
    return False


def _cert_digest() -> str:
    """Дайджест файлов сертификата и ключа (пусто — файлы не заданы или недоступны)."""
    if not settings.se_cert or not settings.se_key:
        return ""
    h = hashlib.sha256()
    try:
        for name in (settings.se_cert, settings.se_key):
            h.update(Path(name).read_bytes())
    except OSError as exc:
        log.warning("сертификат SoftEther недоступен (%s): %s", name, exc)
        return ""
    ok, why = cert_key_pair_ok(Path(settings.se_cert), Path(settings.se_key))
    if not ok:
        log.error("сертификат SoftEther не загружен: %s (%s)", why, settings.se_cert)
        return ""
    return h.hexdigest()


def _push_routes(net: Network, gateway: str) -> list[str]:
    """Маршруты, которые DHCP хаба передаёт клиентам: подсети LAN при allow_lan."""
    if not net.allow_lan:
        return []
    routes = []
    for cidr in settings.lan_subnet_list:
        lan = ipam.parse_cidr(cidr)
        routes.append(f"{lan.network_address}/{lan.netmask}/{gateway}")
    return routes


def sync_softether(db: Session) -> None:
    """Приводит SoftEther в соответствие с БД. Требует root."""
    if settings.softether_mode != "real":
        return
    if not Path(settings.vpncmd_path).exists():
        log.warning("vpncmd не найден (%s) — SoftEther не настраивается", settings.vpncmd_path)
        return

    state = load_state()
    hubs_state: dict = state.setdefault("hubs", {})
    plans = _softether_plans(db)

    # --- TCP-листенер SSTP (OpenVPN/1194 и SE-UDP/5555 встроены и не отключаются) ---
    want_ports = {settings.sstp_port} if any(
        l.protocol == "softether-sstp" for _, ls, _ in plans for l in ls) else set()
    for port in sorted(want_ports):
        try:
            if se_ensure_listener(port):
                log.info("SoftEther: создан TCP-листенер %d", port)
        except ProtocolError as exc:
            log.error("SoftEther: листенер %d: %s", port, exc)
    for port in sorted(set(state.get("listeners", [])) - want_ports):
        try:
            if se_delete_listener(port):
                log.info("SoftEther: удалён TCP-листенер %d", port)
        except ProtocolError as exc:
            log.error("SoftEther: удаление листенера %d: %s", port, exc)
    state["listeners"] = sorted(want_ports)

    # --- хабы: мост на TAP, адрес шлюза, SecureNAT/DHCP, пользователи ---
    wanted: dict[str, dict] = {}
    now = datetime.now(timezone.utc)
    for net, listeners, plan in plans:
        hub = _hub_of(net, listeners)
        device = f"{settings.wg_interface_prefix}{net.id}"
        wanted[hub] = {"device": device, "network_id": net.id}
        adapter = SoftEtherAdapter(hub, "real")
        members = list(db.scalars(select(Member).where(Member.network_id == net.id)))
        try:
            if adapter.ensure_hub():
                log.info("SoftEther: создан хаб %s", hub)
            if adapter.ensure_bridge(device):
                log.info("SoftEther: хаб %s подключён мостом к %s", hub, adapter.tap_name(device))
            adapter.ensure_tap_address(device, f"{plan.tap_ip}/{plan.prefixlen}")
            dns = [d.strip() for d in net.dns_servers.split(",") if d.strip()][:2]
            if adapter.sync_hub_network(
                ip=plan.host_ip, mask=plan.mask,
                pool_start=plan.pool_start, pool_end=plan.pool_end,
                gateway=plan.tap_ip, dns=dns,
                push_routes=_push_routes(net, plan.tap_ip), nat=False,
            ):
                log.info("SoftEther: обновлены настройки сети хаба %s", hub)
            hub_state = adapter.load_state()
            accounts = [
                {"username": m.se_username, "password": se_password_of(m),
                 "hostname": m.hostname, "blocked": m.is_blocked}
                for m in members if m.se_username
            ]
            if adapter.sync_users(accounts, hub_state):
                log.info("SoftEther: обновлены пользователи хаба %s (%d)", hub, len(accounts))
            adapter.save_state(hub_state)
        except ProtocolError as exc:
            log.error("%s: SoftEther: %s", net.name, exc)
            continue

        # --- сессии и статистика SoftEther ---
        try:
            sessions = adapter.list_sessions()
        except ProtocolError as exc:
            log.warning("%s: SoftEther: сессии: %s", net.name, exc)
            sessions = set()
        for m in members:
            if m.is_blocked or not m.se_username:
                continue
            if m.se_username in sessions:
                m.status = "online"
                m.last_seen_at = now
                st = adapter.user_stats(m.se_username)
                if st:
                    m.rx_bytes, m.tx_bytes = st["rx"], st["tx"]
            elif m.status == "online" and (
                m.last_seen_at is None
                or (now - m.last_seen_at).total_seconds() > settings.heartbeat_online_seconds
            ):
                m.status = "offline"
    db.commit()

    # --- хабы, которых больше нет в БД ---
    for hub in sorted(set(hubs_state) - set(wanted)):
        adapter = SoftEtherAdapter(hub, "real")
        try:
            adapter.delete_bridge()
            if hub in adapter.list_hubs():
                _vpncmd(f"HubDelete {hub}")
            log.info("SoftEther: удалён хаб %s", hub)
        except ProtocolError as exc:
            log.error("SoftEther: удаление хаба %s: %s", hub, exc)
            continue
        hubs_state.pop(hub, None)
        adapter.state_path.unlink(missing_ok=True)

    # --- L2TP/IPsec: один PSK и один IKE-сервер на весь узел ---
    # Настраивается после хабов: /DEFAULTHUB применяется, только если хаб существует.
    l2tp_hubs = [_hub_of(net, ls) for net, ls, _ in plans
                 if any(l.protocol == "softether-l2tp" for l in ls)]
    ipsec_on = bool(l2tp_hubs)
    if ipsec_on and not PSK_RE.fullmatch(settings.l2tp_psk):
        log.error("CSLVPN_L2TP_PSK должен содержать 8–32 символа (латиница, цифры, . _ -): "
                  "L2TP/IPsec не включён")
        ipsec_on = False
    restart = False
    try:
        if se_configure_ipsec(enabled=ipsec_on, psk=settings.l2tp_psk,
                              default_hub=l2tp_hubs[0] if l2tp_hubs else "DEFAULT"):
            log.info("SoftEther: L2TP/IPsec %s", "включён" if ipsec_on else "выключен")
            restart = True
    except ProtocolError as exc:
        log.error("SoftEther: IPsec: %s", exc)
    if ipsec_on and not udp_listening(IKE_PORTS):
        log.warning("SoftEther: UDP 500/4500 не слушают — перезапускаю службу")
        restart = True

    # --- TLS-сертификат для SSTP/OpenVPN ---
    digest = _cert_digest()
    if digest and digest != state.get("cert"):
        try:
            se_install_certificate(Path(settings.se_cert), Path(settings.se_key))
            state["cert"] = digest
            restart = True
            log.info("SoftEther: загружен сертификат %s", settings.se_cert)
        except ProtocolError as exc:
            log.error("SoftEther: сертификат: %s", exc)

    if restart:
        restart_softether(wait_ike=ipsec_on)
        # При перезапуске SoftEther пересоздаёт TAP-устройства мостов —
        # адреса шлюзов нужно назначить заново.
        for net, listeners, plan in plans:
            device = f"{settings.wg_interface_prefix}{net.id}"
            try:
                if SoftEtherAdapter(_hub_of(net, listeners), "real").ensure_tap_address(
                    device, f"{plan.tap_ip}/{plan.prefixlen}"
                ):
                    log.info("SoftEther: адрес %s/%s возвращён на %s",
                             plan.tap_ip, plan.prefixlen, SoftEtherAdapter.tap_name(device))
            except ProtocolError as exc:
                log.error("%s: SoftEther: TAP после перезапуска: %s", net.name, exc)

    # --- сертификат сервера для профилей OpenVPN ---
    cert_path = settings.data_dir / "softether" / "server_cert.pem"
    if restart or not cert_path.exists():
        try:
            se_server_cert(cert_path)
            _align_owner(cert_path)
        except (ProtocolError, OSError) as exc:
            log.warning("SoftEther: не удалось получить сертификат сервера: %s", exc)

    for hub in wanted:
        hubs_state[hub] = wanted[hub]
    save_state(state)


# --------------------------------------------------------------------------- #
# Пересылка между VPN и LAN
# --------------------------------------------------------------------------- #
def vpn_segments(db: Session) -> list[netfilter.VpnSegment]:
    """VPN-интерфейсы активных сетей: WireGuard и TAP-мосты хабов."""
    segments: list[netfilter.VpnSegment] = []
    for net in db.scalars(select(Network).where(Network.is_active.is_(True)).order_by(Network.id)):
        enabled = {l.protocol for l in net.listeners if l.enabled}
        if "wireguard" in enabled:
            # Узел выхода: сеть помечена allow_internet (или включён узел ExitNode
            # для этой сети) — тогда её участникам разрешён NAT в интернет.
            segments.append(netfilter.VpnSegment(
                f"{settings.wg_interface_prefix}{net.id}", net.cidr,
                allow_lan=net.allow_lan, allow_internet=net.allow_internet))
        if enabled & set(SOFTETHER_PROTOCOLS) and ipam.hub_plan(net.cidr) is not None:
            segments.append(netfilter.VpnSegment(
                SoftEtherAdapter.tap_name(f"{settings.wg_interface_prefix}{net.id}"), net.cidr,
                allow_lan=net.allow_lan, allow_internet=net.allow_internet))
    return segments


def exit_node_segments(db: Session) -> list[str]:
    """Подсети сетей, у которых включён «выход в интернет через узел».

    Возвращает список CIDR: их трафик получает MASQUERADE на внешний интерфейс.
    Узел ExitNode сам по себе WireGuard-порт не занимает: он использует порт
    сетевого интерфейса, поэтому NAT настраивается по подсети сети.
    """
    nodes = list(db.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))))
    if not nodes:
        return []
    allowed = {n.name for n in nodes if n.allow_internet}
    cidrs: list[str] = []
    for net in db.scalars(select(Network).where(Network.is_active.is_(True))):
        enabled = {l.protocol for l in net.listeners if l.enabled}
        if "wireguard" not in enabled:
            continue
        # Сеть участвует в выходе, если админ разрешил интернет сети или
        # существует включённый узел выхода.
        if net.allow_internet or allowed:
            cidrs.append(net.cidr)
    return cidrs


def sync_netfilter(db: Session) -> None:
    if settings.wg_mode != "real" and settings.softether_mode != "real":
        return
    segments = vpn_segments(db)
    if not segments:
        return
    wan = netfilter.default_route_iface()
    if not wan:
        log.warning("маршрут по умолчанию не найден — правила пересылки не применены")
        return
    try:
        netfilter.apply_rules(segments, lan_nets=settings.lan_subnet_list,
                              wan_iface=wan, lan_nat=settings.lan_nat,
                              exit = exit_node_segments(db))
    except (netfilter.NetfilterError, ValueError) as exc:
        log.error("netfilter: %s", exc)


# --------------------------------------------------------------------------- #
def sync(dry_run: bool = False) -> int:
    changed = 0
    with SessionLocal() as db:
        changed = sync_wireguard(db, dry_run=dry_run)
        if not dry_run:
            try:
                sync_softether(db)
            except Exception:  # noqa: BLE001 — сбой SoftEther не должен ломать WireGuard
                log.exception("SoftEther: сбой синхронизации")
            try:
                sync_netfilter(db)
            except Exception:  # noqa: BLE001
                log.exception("netfilter: сбой синхронизации")
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="CSL-VPN · синхронизация WireGuard, SoftEther и firewall")
    parser.add_argument("--dry-run", action="store_true", help="только сформировать конфиги")
    args = parser.parse_args()
    n = sync(dry_run=args.dry_run)
    log.info("Обработано сетей: %d", n)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
