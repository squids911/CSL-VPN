"""Применение серверных конфигураций ко всем сетям (WireGuard + firewall).

Запускается по таймеру systemd (cslvpn-wg-sync.timer) и вручную:
    python -m cslvpn.sync_wireguard [--dry-run]

Поведение:
  * для каждой активной сети рендерит <iface>.conf из БД;
  * в режиме real выполняет `wg syncconf` (без разрыва существующих сессий),
    при отсутствии интерфейса — `wg-quick up`;
  * собирает статистику пиров и обновляет статусы устройств в БД;
  * пересобирает правила пересылки (VPN↔VPN, VPN↔LAN) и NAT для «выхода в
    интернет через узел» в цепочках CSLVPN-*.

Всё, что требует root (wg, ip, iptables) выполняется здесь — панель работает
от сервисного пользователя и только формирует конфигурацию.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import case, or_, select, update
from sqlalchemy.orm import Session

from . import netfilter
from .config import settings
from .db import SessionLocal
from .models import ExitNode, Listener, Member, Network
from .protocols import WireGuardAdapter, apply_server_config
from .service import render_network_server_config

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("cslvpn.sync")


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
# Пересылка между VPN и LAN
# --------------------------------------------------------------------------- #
def vpn_segments(db: Session) -> list[netfilter.VpnSegment]:
    """VPN-интерфейсы активных сетей (только WireGuard)."""
    segments: list[netfilter.VpnSegment] = []
    for net in db.scalars(select(Network).where(Network.is_active.is_(True)).order_by(Network.id)):
        enabled = {l.protocol for l in net.listeners if l.enabled}
        if "wireguard" in enabled:
            # Узел выхода: сеть помечена allow_internet (или включён узел ExitNode
            # для этой сети) — тогда её участникам разрешён NAT в интернет.
            segments.append(netfilter.VpnSegment(
                f"{settings.wg_interface_prefix}{net.id}", net.cidr,
                allow_lan=net.allow_lan, allow_internet=net.allow_internet))
    return segments


def exit_node_segments(db: Session) -> list[str]:
    """Подсети сетей, которым разрешён «выход в интернет через узел».

    Возвращает список CIDR: их трафик получает MASQUERADE на внешний интерфейс.
    Узел выхода — это сам сервер (публичный адрес панели), поэтому отдельная
    запись ExitNode не обязательна: функция продукта работает «из коробки»,
    сразу после создания сети. Запись ExitNode нужна, только если сеть
    ограничена по админам (`allow_internet=False` у узла) либо сеть сама
    не разрешает выход (`Network.allow_internet=False` при наличии узла).
    """
    nodes = list(db.scalars(select(ExitNode).where(ExitNode.enabled.is_(True))))
    nodes_allow = any(n.allow_internet for n in nodes)
    cidrs: list[str] = []
    for net in db.scalars(select(Network).where(Network.is_active.is_(True))):
        enabled = {l.protocol for l in net.listeners if l.enabled}
        if "wireguard" not in enabled:
            continue
        # По умолчанию (нет записей ExitNode) выход разрешён всем сетям —
        # NAT сам по себе не даёт доступа: клиент должен поднять профиль
        # wireguard-exit со своим ключом WireGuard.
        if nodes and not nodes_allow:
            continue
        if nodes and not net.allow_internet:
            continue
        cidrs.append(net.cidr)
    return cidrs


def sync_netfilter(db: Session) -> None:
    if settings.wg_mode != "real":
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
                sync_netfilter(db)
            except Exception:  # noqa: BLE001
                log.exception("netfilter: сбой синхронизации")
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="CSL-VPN · синхронизация WireGuard и firewall")
    parser.add_argument("--dry-run", action="store_true", help="только сформировать конфиги")
    args = parser.parse_args()
    n = sync(dry_run=args.dry_run)
    log.info("Обработано сетей: %d", n)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
