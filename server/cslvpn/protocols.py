"""Протокольные адаптеры.

Каждый адаптер умеет:
  * render_server_config(...)  — сформировать конфигурацию серверной стороны;
  * render_client_config(...)  — сформировать конфигурацию/профиль клиента;
  * apply(...)                 — применить изменения (в lab-режиме пишет файлы,
                                 в real-режиме вызывает wg(8)/vpncmd).

Lab-режим позволяет запускать всю систему (включая админку и выгрузку
конфигов) без root и без установленного WireGuard/SoftEther — удобно для
разработки, демонстрации и автотестов. Real-режим включается переменными
CSLVPN_WG_MODE=real / CSLVPN_SE_MODE=real.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .config import settings
from .crypto import wg_pubkey_from_private


@dataclass
class RenderedConfig:
    path: Path
    text: str
    meta: dict


class ProtocolError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# WireGuard
# --------------------------------------------------------------------------- #
def _align_owner(path: Path) -> None:
    """Передаёт файл/каталог владельцу родительского каталога, если процесс
    запущен от root (таймер wg-sync), а панель работает от сервисного
    пользователя. Иначе панель не сможет перезаписать конфиг."""
    try:
        if os.geteuid() != 0:
            return
        parent = path.parent.stat()
        if parent.st_uid == 0:
            return
        os.chown(path, parent.st_uid, parent.st_gid)
    except OSError:
        pass


def _write_if_changed(path: Path, text: str, mode: int = 0o600) -> bool:
    """Пишет файл, только если содержимое изменилось. Возвращает True при записи."""
    try:
        if path.exists() and path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    _align_owner(path)
    return True


def apply_server_config(iface: str, conf: Path) -> tuple[bool, str]:
    """Применяет серверный конфиг WireGuard.

    Поднятый интерфейс — `wg syncconf` (без разрыва сессий), отсутствующий —
    `wg-quick up` (нужен root). Возвращает (успех, текст ошибки).
    """
    if subprocess.run(["ip", "link", "show", iface], capture_output=True).returncode == 0:
        # wg syncconf не понимает ключи wg-quick (Address, DNS, SaveConfig) —
        # отдаём ему только то, что понимает wg(8)
        stripped = subprocess.run(["wg-quick", "strip", str(conf)],
                                  capture_output=True, text=True)
        if stripped.returncode != 0:
            return False, stripped.stderr.strip()
        res = subprocess.run(["wg", "syncconf", iface, "/dev/stdin"],
                             input=stripped.stdout, capture_output=True, text=True)
    else:
        res = subprocess.run(["wg-quick", "up", str(conf)],
                             capture_output=True, text=True)
    return res.returncode == 0, res.stderr.strip()


class WireGuardAdapter:
    protocol = "wireguard"

    def __init__(self, iface: str, mode: str | None = None):
        self.iface = iface
        self.mode = mode or settings.wg_mode
        self.dir = settings.data_dir / "wireguard"
        self.dir.mkdir(parents=True, exist_ok=True)
        _align_owner(self.dir)

    @property
    def config_path(self) -> Path:
        return self.dir / f"{self.iface}.conf"

    def render_server_config(
        self,
        *,
        private_key: str,
        listen_port: int,
        address: str,
        peers: list[dict],
        dns: str = "",
    ) -> RenderedConfig:
        lines = [
            "# Сгенерировано CSL-VPN. Не редактировать вручную.",
            "[Interface]",
            f"Address = {address}",
            f"ListenPort = {listen_port}",
            f"PrivateKey = {private_key}",
            "SaveConfig = false",
        ]
        if dns:
            lines.append(f"DNS = {dns}")
        for p in peers:
            lines += [
                "",
                f"# member:{p['member_id']} host:{p['hostname']}",
                "[Peer]",
                f"PublicKey = {p['public_key']}",
            ]
            if p.get("preshared_key"):
                lines.append(f"PresharedKey = {p['preshared_key']}")
            lines.append(f"AllowedIPs = {p['vpn_ip']}/32")
            if p.get("blocked"):
                lines.append("# blocked: пир отключён администратором")
        text = "\n".join(lines) + "\n"
        self.config_path.write_text(text, encoding="utf-8")
        # конфиг содержит приватный ключ сервера — доступ только владельцу
        self.config_path.chmod(0o600)
        _align_owner(self.config_path)
        meta = {"iface": self.iface, "port": listen_port, "peers": len(peers)}
        return RenderedConfig(self.config_path, text, meta)

    def render_client_config(
        self,
        *,
        network_name: str,
        client_private_key: str,
        client_address: str,
        server_public_key: str,
        endpoint_host: str,
        endpoint_port: int,
        allowed_ips: str,
        dns: str,
        preshared_key: str = "",
        mtu: int = 1420,
        keepalive: int = 25,
        tag: str = "",
    ) -> str:
        lines = [
            f"# CSL-VPN · сеть «{network_name}»" + (f" · {tag}" if tag else ""),
            "[Interface]",
            f"PrivateKey = {client_private_key}",
            f"Address = {client_address}/32",
            f"DNS = {dns}" if dns else "",
            f"MTU = {mtu}",
            "",
            "[Peer]",
            f"PublicKey = {server_public_key}",
            f"PresharedKey = {preshared_key}" if preshared_key else "",
            f"AllowedIPs = {allowed_ips}",
            f"Endpoint = {endpoint_host}:{endpoint_port}",
            "PersistentKeepalive = 25" if keepalive else "",
        ]
        return "\n".join([line for line in lines if line != ""] if False else lines) + "\n"

    def apply(self, conf: RenderedConfig) -> None:
        if self.mode != "real":
            return
        if not shutil.which("wg"):
            raise ProtocolError("wg(8) не найден: установите wireguard-tools")
        if not self.config_path.exists():
            raise ProtocolError("конфигурация интерфейса не создана")
        # Панель работает от сервисного пользователя, а wg-quick требует root:
        # конфиг применяет таймер cslvpn-wg-sync (раз в 2 минуты).
        if os.geteuid() != 0:
            return
        ok, err = apply_server_config(self.iface, self.config_path)
        if not ok:
            raise ProtocolError(f"wg {self.iface}: {err}")

    def dump_peer_stats(self) -> dict[str, dict]:
        """Возвращает {public_key: {rx, tx, handshake, endpoint}} для построения статистики."""
        if self.mode != "real" or not shutil.which("wg"):
            return {}
        res = subprocess.run(
            ["wg", "show", self.iface, "dump"], capture_output=True, text=True, check=False
        )
        if res.returncode != 0:
            return {}
        out: dict[str, dict] = {}
        for line in res.stdout.strip().splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue
            out[parts[0]] = {
                "endpoint": parts[2],
                "handshake": int(parts[4] or 0),
                "rx": int(parts[5] or 0),
                "tx": int(parts[6] or 0),
            }
        return out


# --------------------------------------------------------------------------- #
# Протоколы
# --------------------------------------------------------------------------- #
# CSL-VPN работает только по WireGuard: единственный транспорт, единственный
# тип профиля. Всё остальное (SSTP/L2TP/OpenVPN/SoftEther, нативный
# L2TP/IPsec на xl2tpd и strongSwan) удалено из продукта.
ALL_PROTOCOLS = {
    "wireguard": {
        "port": None,
        "transport": "UDP",
        "desc": "WireGuard (единственный протокол: ядро ОС, максимальная скорость)",
    },
}

PROTOCOL_LABELS = {"wireguard": "WireGuard"}

# Перемычки для кода, который ещё смотрит на «другие протоколы»: после
# WG-only они всегда пусты, чтобы ветки не включались.
SOFTETHER_PROTOCOLS: dict[str, dict] = {}
NATIVE_PROTOCOLS: dict[str, dict] = {}
IKE_UDP_PORT = 500

# PSK остаётся только у WireGuard; формат проверяется при выдаче профиля.
PSK_RE = re.compile(r"[A-Za-z0-9._-]{8,32}")


def server_public_key_from_private(priv: str) -> str:
    return wg_pubkey_from_private(priv)
