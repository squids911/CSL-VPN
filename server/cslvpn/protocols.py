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

import json
import shutil
import subprocess
from dataclasses import dataclass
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
class WireGuardAdapter:
    protocol = "wireguard"

    def __init__(self, iface: str, mode: str | None = None):
        self.iface = iface
        self.mode = mode or settings.wg_mode
        self.dir = settings.data_dir / "wireguard"
        self.dir.mkdir(parents=True, exist_ok=True)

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
        subprocess.run(
            ["wg-quick", "down", str(self.iface)], capture_output=True, check=False
        )
        res = subprocess.run(
            ["wg-quick", "up", str(self.iface)], capture_output=True, text=True, check=False
        )
        if res.returncode != 0:
            raise ProtocolError(f"wg-quick up {self.iface}: {res.stderr.strip()}")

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
# SoftEther (SSTP / L2TP/IPsec / OpenVPN / SE-UDP через один хаб)
# --------------------------------------------------------------------------- #
SOFTETHER_PROTOCOLS = {
    "softether-sstp": {"port": 443, "transport": "TCP", "desc": "SSTP (SSL/TLS, обход DPI, стабильно на Windows)"},
    "softether-l2tp": {"port": 1701, "transport": "UDP", "desc": "L2TP/IPsec (нативный клиент Windows, без ПО)"},
    "softether-openvpn": {"port": 1194, "transport": "UDP", "desc": "OpenVPN (мобильные клиенты)"},
    "softether-udp": {"port": 5555, "transport": "UDP", "desc": "родной SoftEther-протокол (UDP-акселерация)"},
}


class SoftEtherAdapter:
    def __init__(self, hub: str, mode: str | None = None):
        self.hub = hub
        self.mode = mode or settings.softether_mode
        self.dir = settings.data_dir / "softether"
        self.dir.mkdir(parents=True, exist_ok=True)

    def render_hub_profile(self, *, network_name: str, cidr: str, members: list[dict]) -> RenderedConfig:
        profile = {
            "hub": self.hub,
            "network": network_name,
            "virtual_network": cidr,
            "members": members,
        }
        path = self.dir / f"{self.hub}.json"
        text = json.dumps(profile, ensure_ascii=False, indent=2)
        path.write_text(text, encoding="utf-8")
        return RenderedConfig(path, text, {"hub": self.hub, "members": len(members)})

    def render_client_profile(self, *, host: str, port: int, username: str, password: str,
                              protocol: str, cipher: str = "AES128-SHA") -> str:
        kind = {"softether-sstp": "sstp", "softether-l2tp": "l2tp", "softether-udp": "softether",
                "softether-openvpn": "openvpn"}.get(protocol, "softether")
        if kind == "sstp":
            return (
                f"# CSL-VPN · профиль SSTP\n"
                f"[SSTP]\nServer={host}:{port}\nUsername={username}\nPassword={password}\n"
                f"AuthType=MSCHAPv2\nTLSVerify=1\nHub={self.hub}\n"
            )
        if kind == "l2tp":
            return (
                f"# CSL-VPN · профиль L2TP/IPsec\n[L2TP]\nServer={host}\nUsername={username}\n"
                f"Password={password}\nPreSharedKey=<IPsec-PSK из панели>\nHub={self.hub}\n"
            )
        if kind == "openvpn":
            return (
                f"# CSL-VPN · профиль OpenVPN (каталог клиента SoftEther)\n"
                f"remote {host} {port} udp\nproto udp\nauth-user-pass\n"
                f"<auth-user-pass> username={username} password={password}\n"
            )
        return (
            f"# CSL-VPN · профиль SoftEther VPN Client\n"
            f"AccountName=CSL-VPN {self.hub}\nHostname={host}\nPort={port}\n"
            f"Hub={self.hub}\nUsername={username}\nPassword={password}\n"
            f"Encrypt=1\nCipher={cipher}\n"
        )

    def create_account(self, member: dict) -> None:
        if self.mode != "real":
            return
        vpncmd = Path(settings.vpncmd_path)
        if not vpncmd.exists():
            raise ProtocolError(f"vpncmd не найден: {vpncmd}")
        cmds = [
            f"Hub {self.hub}",
            f"UserCreate {member['se_username']} /GROUP:none /REALNAME:{member['hostname']} /NOTE:CSL-VPN",
            f"UserPasswordSet {member['se_username']} /PASSWORD:{member['se_password']}",
            f"UserGet {member['se_username']}",
        ]
        res = subprocess.run(
            [str(vpncmd), "/SERVER", "localhost", "/CMD"],
            input="\n".join(cmds) + "\n",
            capture_output=True, text=True, check=False,
        )
        if res.returncode != 0:
            raise ProtocolError(f"vpncmd: {res.stderr.strip() or res.stdout.strip()}")


def server_public_key_from_private(priv: str) -> str:
    return wg_pubkey_from_private(priv)
