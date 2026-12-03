"""Управление туннелем на стороне клиента.

Три реализации:
  * WireGuardTunnel   — wg-quick / wireguard.exe (Windows) или wg-quick (Linux);
  * SoftEtherTunnel   — vpncmd-аккаунт + vpnclient / vpncmd (кросс-платформенно);
  * L2TPTunnel        — нативный L2TP/IPsec Windows (PowerShell) или strongSwan.

Режим dry-run (CSLVPN_DRY_RUN=1) используется демо-стендом и тестами:
конфигурации пишутся на диск, команды не выполняются.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .settings import data_dir, is_linux, is_windows


def dry_run() -> bool:
    return os.getenv("CSLVPN_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}


@dataclass
class TunnelResult:
    ok: bool
    message: str
    detail: str = ""


def _run(cmd: list[str], *, input_text: str | None = None, timeout: int = 60) -> TunnelResult:
    if dry_run():
        return TunnelResult(True, "dry-run: команда не выполнялась", " ".join(cmd))
    try:
        res = subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                             timeout=timeout, check=False)
    except FileNotFoundError:
        return TunnelResult(False, f"Не найден исполняемый файл: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return TunnelResult(False, "Команда не завершилась вовремя", " ".join(cmd))
    ok = res.returncode == 0
    return TunnelResult(ok, res.stdout.strip()[-500:] if ok else res.stderr.strip()[-500:],
                        " ".join(cmd))


# --------------------------------------------------------------------------- #
# WireGuard
# --------------------------------------------------------------------------- #
class WireGuardTunnel:
    name = "wireguard"

    def __init__(self, iface: str = "cslvpn"):
        self.iface = iface
        self.dir = data_dir() / "wireguard"
        self.dir.mkdir(parents=True, exist_ok=True)

    @property
    def config_path(self) -> Path:
        return self.dir / f"{self.iface}.conf"

    def write_config(self, text: str) -> Path:
        self.config_path.write_text(text, encoding="utf-8")
        if not is_windows():
            try:
                os.chmod(self.config_path, 0o600)
            except OSError:
                pass
        return self.config_path

    def up(self, config_text: str) -> TunnelResult:
        path = self.write_config(config_text)
        if is_windows():
            exe = shutil.which("wireguard") or r"C:\Program Files\WireGuard\wireguard.exe"
            if not dry_run() and not Path(exe).exists():
                return TunnelResult(
                    False,
                    "Не установлен клиент WireGuard for Windows",
                    "Установите пакет wireguard-amd64.msi (входит в дистрибутив CSL-VPN)",
                )
            return _run([exe, "/installtunnelservice", str(path)])
        if not dry_run() and not shutil.which("wg-quick"):
            if is_windows():
                return TunnelResult(False, "Не установлен WireGuard for Windows")
            return TunnelResult(False, "Не установлен wireguard-tools",
                                "sudo apt install wireguard-tools  |  sudo dnf install wireguard-tools")
        return _run(["wg-quick", "up", str(path)])

    def down(self) -> TunnelResult:
        if is_windows():
            return _run(["sc", "stop", f"WireGuardTunnel${self.iface}"])
        if not dry_run() and not shutil.which("wg-quick"):
            return TunnelResult(False, "Не установлен wireguard-tools")
        return _run(["wg-quick", "down", str(self.config_path)])

    def stats(self) -> dict:
        if dry_run() or not shutil.which("wg"):
            return {}
        res = subprocess.run(["wg", "show", self.iface, "dump"], capture_output=True, text=True)
        if res.returncode != 0:
            return {}
        rows = res.stdout.strip().splitlines()[1:]
        rx = tx = 0
        handshake = 0
        endpoint = ""
        for row in rows:
            parts = row.split("\t")
            if len(parts) >= 8:
                endpoint = parts[2]
                handshake = max(handshake, int(parts[4] or 0))
                rx += int(parts[5] or 0)
                tx += int(parts[6] or 0)
        return {"rx": rx, "tx": tx, "handshake": handshake, "endpoint": endpoint}


# --------------------------------------------------------------------------- #
# SoftEther (SSTP / L2TP / родной протокол — всё через один хаб)
# --------------------------------------------------------------------------- #
class SoftEtherTunnel:
    name = "softether"

    def __init__(self, account: str = "CSL-VPN"):
        self.account = account
        self.dir = data_dir() / "softether"
        self.dir.mkdir(parents=True, exist_ok=True)

    def _vpncmd(self) -> str:
        candidates = [
            os.getenv("CSLVPN_VPNCMD", ""),
            r"C:\Program Files\SoftEther VPN Client\vpncmd.exe",
            r"C:\Program Files (x86)\SoftEther VPN Client\vpncmd.exe",
            "/usr/local/vpnclient/vpncmd",
            "/usr/lib/softether/vpnclient/vpncmd",
        ]
        for c in candidates:
            if c and Path(c).exists():
                return c
        return shutil.which("vpncmd") or "vpncmd"

    def configure(self, *, host: str, port: int, hub: str, username: str, password: str) -> TunnelResult:
        """Создаёт/обновляет аккаунт SoftEther VPN Client по профилю от сервера."""
        script = "\n".join([
            "AccountDelete CSL-VPN",
            f"AccountCreate CSL-VPN /SERVER:{host}:{port} /HUB:{hub} /USERNAME:{username} /NICNAME:CSL-VPN",
            f"AccountPasswordSet CSL-VPN /PASSWORD:{password} /TYPE:standard",
            "AccountEncryptDisable CSL-VPN",
            "AccountStatusGet CSL-VPN",
        ]) + "\n"
        (self.dir / "setup.txt").write_text(script, encoding="utf-8")
        return _run([self._vpncmd(), "/CLIENT", "/CMD"], input_text=script, timeout=90)

    def up(self) -> TunnelResult:
        return _run([self._vpncmd(), "/CLIENT", "/CMD"], input_text="AccountConnect CSL-VPN\n", timeout=90)

    def down(self) -> TunnelResult:
        return _run([self._vpncmd(), "/CLIENT", "/CMD"], input_text="AccountDisconnect CSL-VPN\n", timeout=60)

    def stats(self) -> dict:
        return {}


# --------------------------------------------------------------------------- #
# L2TP/IPsec — нативный Windows-стек (без стороннего ПО)
# --------------------------------------------------------------------------- #
class L2TPTunnel:
    name = "softether-l2tp"

    def __init__(self, connection_name: str = "CSL-VPN"):
        self.conn = connection_name

    def configure(self, *, host: str, username: str, password: str, psk: str) -> TunnelResult:
        if not is_windows() and not dry_run():
            return TunnelResult(
                False, "L2TP настраивается через NetworkManager / strongSwan",
                "cmcli: nmcli connection add type vpn ... ; см. docs/client-linux.md",
            )
        script = f"""
$ErrorActionPreference = 'Stop'
$name = '{self.conn}'
$existing = Get-VpnConnection -Name $name -ErrorAction SilentlyContinue
if ($existing) {{ Remove-VpnConnection -Name $name -Force -ErrorAction SilentlyContinue }}
Add-VpnConnection -Name $name -ServerAddress '{host}' -TunnelType L2tp `
  -L2tpPsk '{psk}' -EncryptionLevel Required -AuthenticationMethod MSChapv2 `
  -RememberCredential -Force -SplitTunneling:$false
Add-VpnConnectionTriggerTrustedNetwork -Name $name -DnsSuffix '{host}' -ErrorAction SilentlyContinue
"""
        if dry_run():
            return TunnelResult(True, "dry-run: PowerShell не выполнялся", script[:200])
        return _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=90)

    def up(self) -> TunnelResult:
        if not is_windows():
            return _run(["nmcli", "connection", "up", self.conn])
        return _run(["rasdial", self.conn])

    def down(self) -> TunnelResult:
        if not is_windows():
            return _run(["nmcli", "connection", "down", self.conn])
        return _run(["rasdial", self.conn, "/disconnect"])


# --------------------------------------------------------------------------- #
# Фабрика
# --------------------------------------------------------------------------- #
def make_tunnel(protocol: str):
    if protocol == "wireguard":
        return WireGuardTunnel()
    if protocol in {"softether-sstp", "softether-udp", "softether-openvpn"}:
        return SoftEtherTunnel()
    if protocol == "softether-l2tp":
        return L2TPTunnel()
    raise ValueError(f"Неизвестный протокол: {protocol}")


def platform_banner() -> str:
    return f"{platform.system()} {platform.release()} · Python {sys.version.split()[0]}"
