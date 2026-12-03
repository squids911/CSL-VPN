"""Применение серверных конфигураций WireGuard ко всем сетям.

Запускается по таймеру systemd (cslvpn-wg-sync.timer) и вручную:
    python -m cslvpn.sync_wireguard [--dry-run]

Поведение:
  * для каждой активной сети рендерит <iface>.conf из БД;
  * в режиме real выполняет `wg syncconf` (без разрыва существующих сессий),
    при отсутствии интерфейса — `wg-quick up`;
  * собирает статистику пиров и обновляет статусы устройств в БД.
"""
from __future__ import annotations

import argparse
import logging
import subprocess
from datetime import datetime, timezone

from sqlalchemy import select

from .config import settings
from .db import SessionLocal
from .models import Member, Network
from .protocols import WireGuardAdapter
from .service import render_network_server_config

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("cslvpn.sync")


def _iface_up(iface: str) -> bool:
    return subprocess.run(["ip", "link", "show", iface], capture_output=True).returncode == 0


def sync(dry_run: bool = False) -> int:
    changed = 0
    with SessionLocal() as db:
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
                if _iface_up(iface):
                    # wg syncconf не понимает ключи wg-quick (Address, DNS,
                    # SaveConfig) — отдаём ему только то, что понимает wg(8)
                    stripped = subprocess.run(["wg-quick", "strip", str(conf)],
                                              capture_output=True, text=True)
                    if stripped.returncode != 0:
                        log.error("%s: %s", iface, stripped.stderr.strip())
                        continue
                    res = subprocess.run(["wg", "syncconf", iface, "/dev/stdin"],
                                         input=stripped.stdout, capture_output=True, text=True)
                else:
                    res = subprocess.run(["wg-quick", "up", str(conf)],
                                         capture_output=True, text=True)
                if res.returncode != 0:
                    log.error("%s: %s", iface, res.stderr.strip())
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
                now = datetime.now(timezone.utc)
                for pub, st in stats.items():
                    m = peers.get(pub)
                    if not m or m.is_blocked:
                        continue
                    m.rx_bytes, m.tx_bytes = st["rx"], st["tx"]
                    m.last_endpoint = st["endpoint"] or m.last_endpoint
                    if st["handshake"]:
                        m.last_handshake_at = datetime.fromtimestamp(st["handshake"], tz=timezone.utc)
                        m.status = "online"
                        m.last_seen_at = m.last_handshake_at
                db.commit()
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="CSL-VPN · синхронизация WireGuard")
    parser.add_argument("--dry-run", action="store_true", help="только сформировать конфиги")
    args = parser.parse_args()
    n = sync(dry_run=args.dry_run)
    log.info("Обработано сетей: %d", n)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
