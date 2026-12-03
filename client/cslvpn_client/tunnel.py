"""Управление туннелем на стороне клиента.

Реализации:
  * WireGuardTunnel     — wireguard.exe (Windows) / wg-quick (Linux);
  * SoftEtherTunnel     — аккаунт SoftEther VPN Client через vpncmd;
  * L2TPTunnel          — L2TP/IPsec SoftEther (учётка хаба);
  * NativeL2tpTunnel    — нативный L2TP/IPsec: Windows RAS (Add-VpnConnection)
                          или NetworkManager (nmcli) на Linux.

Важные правила:
  * пароли и PSK никогда не попадают в текст ошибок/логов (см. `_redact`);
  * режим «шлюз не нужен»: маршрутизируются только адреса сети (split tunnel),
    никакого `0.0.0.0/0` через VPN;
  * dry-run (CSLVPN_DRY_RUN=1) пишет профили на диск, команды не выполняет.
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

# Ссылка на официальный клиент WireGuard для Windows (установщик показывает её,
# если клиент не найден).
WIREGUARD_WINDOWS_URL = "https://www.wireguard.com/install/"

# Кандидаты расположения wireguard.exe (MSI ставит в Program Files).
_WG_CANDIDATES = (
    r"C:\Program Files\WireGuard\wireguard.exe",
    r"C:\Program Files (x86)\WireGuard\wireguard.exe",
)

# SoftEther VPN Client: официальный установщик (интерактивный — тихой установки
# у него нет), флаг /S он игнорирует, поэтому в установщике клиента его запускаем
# обычным образом. vpncmd используется клиентом для аккаунтов SSTP/SE-UDP.
SOFTETHER_WINDOWS_URL = (
    "https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/releases/download/"
    "v4.44-9807-rtm/softether-vpnclient-v4.44-9807-rtm-2025.04.16-windows-x86_x64-intel.exe"
)
_SOFTETHER_VPNCMD_CANDIDATES = (
    r"C:\Program Files\SoftEther VPN Client\vpncmd.exe",
    r"C:\Program Files (x86)\SoftEther VPN Client\vpncmd.exe",
)


def dry_run() -> bool:
    return os.getenv("CSLVPN_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}


@dataclass
class TunnelResult:
    ok: bool
    message: str
    detail: str = ""


def _redact(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Убрать секреты из диагностического текста перед показом пользователю."""
    out = text or ""
    for secret in secrets:
        if secret and len(secret) >= 3:
            out = out.replace(secret, "***")
    return out


def _run(cmd: list[str], *, input_text: str | None = None, timeout: int = 60,
         secrets: tuple[str, ...] = ()) -> TunnelResult:
    if dry_run():
        return TunnelResult(True, "dry-run: команда не выполнялась",
                            _redact(" ".join(cmd), secrets))
    try:
        res = subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                             timeout=timeout, check=False)
    except FileNotFoundError:
        return TunnelResult(False, f"Не найден исполняемый файл: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return TunnelResult(False, "Команда не завершилась вовремя",
                            _redact(" ".join(cmd), secrets))
    ok = res.returncode == 0
    text = (res.stdout or "").strip() if ok else (res.stderr or res.stdout or "").strip()
    return TunnelResult(ok, _redact(text[-500:], secrets), _redact(" ".join(cmd), secrets))


def wireguard_exe() -> str | None:
    """Путь к wireguard.exe, если он установлен (Windows)."""
    if not is_windows():
        return shutil.which("wg-quick")
    found = shutil.which("wireguard") or shutil.which("wireguard.exe")
    if found:
        return found
    for candidate in _WG_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    return None


def softether_vpncmd() -> str | None:
    """Путь к vpncmd.exe клиента SoftEther (Windows) — признак, что он установлен."""
    override = os.getenv("CSLVPN_VPNCMD", "")
    if override and Path(override).exists():
        return override
    found = shutil.which("vpncmd") or shutil.which("vpncmd.exe")
    if found:
        return found
    for candidate in _SOFTETHER_VPNCMD_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    return None


def is_admin() -> bool:
    if is_windows():
        try:
            import ctypes  # noqa: PLC0415

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - Windows без geteuid
        return False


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
            exe = wireguard_exe()
            if not exe:
                return TunnelResult(
                    False,
                    "Не установлен клиент WireGuard for Windows",
                    f"Скачайте и установите: {WIREGUARD_WINDOWS_URL} "
                    "(файл wireguard-amd64.msi), затем нажмите «Подключиться» снова",
                )
            if not is_admin():
                return TunnelResult(
                    False,
                    "Нужны права администратора",
                    "Туннель WireGuard ставится службой: закройте клиент и запустите "
                    "CSL-VPN от имени администратора",
                )
            res = _run([exe, "/installtunnelservice", str(path)])
            if not res.ok and "already" in (res.message or "").lower():
                # Служба уже стоит с другим конфигом — переустановить.
                _run([exe, "/uninstalltunnelservice", self.iface])
                res = _run([exe, "/installtunnelservice", str(path)])
            return res
        if not dry_run() and not shutil.which("wg-quick"):
            return TunnelResult(False, "Не установлен wireguard-tools",
                                "sudo apt install wireguard-tools  |  sudo dnf install wireguard-tools")
        return _run(["wg-quick", "up", str(path)])

    def down(self) -> TunnelResult:
        if is_windows():
            exe = wireguard_exe()
            if not exe:
                return TunnelResult(False, "Не установлен WireGuard for Windows")
            return _run([exe, "/uninstalltunnelservice", self.iface])
        if not dry_run() and not shutil.which("wg-quick"):
            return TunnelResult(False, "Не установлен wireguard-tools")
        return _run(["wg-quick", "down", str(self.config_path)])

    def stats(self) -> dict:
        """Статистика: на Windows — через службу/реестр недоступно, пробуем `wg show`."""
        if dry_run():
            return {}
        cmd = ["wg", "show", self.iface, "dump"] if shutil.which("wg") else None
        if not cmd:
            return {}
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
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
# SoftEther (SSTP / L2TP / родной протокол / OpenVPN-совместимый вход)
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
            *_SOFTETHER_VPNCMD_CANDIDATES,
            "/usr/local/vpnclient/vpncmd",
            "/usr/lib/softether/vpnclient/vpncmd",
        ]
        for c in candidates:
            if c and Path(c).exists():
                return c
        return shutil.which("vpncmd") or "vpncmd"

    def configure(self, *, host: str, port: int, hub: str, username: str, password: str,
                  nicname: str = "CSL-VPN") -> TunnelResult:
        """Создаёт/обновляет аккаунт SoftEther VPN Client по профилю от сервера."""
        script = "\n".join([
            f"AccountDelete {self.account}",
            f"AccountCreate {self.account} /SERVER:{host}:{port} /HUB:{hub} "
            f"/USERNAME:{username} /NICNAME:{nicname}",
            f"AccountPasswordSet {self.account} /PASSWORD:{password} /TYPE:standard",
            f"AccountEncryptDisable {self.account}",
            f"AccountStatusGet {self.account}",
        ]) + "\n"
        (self.dir / "setup.txt").write_text(script, encoding="utf-8")
        return _run([self._vpncmd(), "/CLIENT", "/CMD"], input_text=script, timeout=90,
                    secrets=(password,))

    def up(self) -> TunnelResult:
        return _run([self._vpncmd(), "/CLIENT", "/CMD"],
                    input_text=f"AccountConnect {self.account}\n", timeout=90)

    def down(self) -> TunnelResult:
        return _run([self._vpncmd(), "/CLIENT", "/CMD"],
                    input_text=f"AccountDisconnect {self.account}\n", timeout=60)

    def stats(self) -> dict:
        return {}


# --------------------------------------------------------------------------- #
# L2TP/IPsec через SoftEther-хаб
# --------------------------------------------------------------------------- #
class L2TPTunnel:
    name = "softether-l2tp"

    def __init__(self, connection_name: str = "CSL-VPN"):
        self.conn = connection_name

    def configure(self, *, host: str, username: str, password: str, psk: str) -> TunnelResult:
        script = f"""
$ErrorActionPreference = 'Stop'
$name = '{self.conn}'
$existing = Get-VpnConnection -Name $name -ErrorAction SilentlyContinue
if ($existing) {{ Remove-VpnConnection -Name $name -Force -ErrorAction SilentlyContinue }}
Add-VpnConnection -Name $name -ServerAddress '{host}' -TunnelType L2tp `
  -L2tpPsk '{psk}' -EncryptionLevel Required -AuthenticationMethod MSChapv2 `
  -RememberCredential -Force -SplitTunneling:$true
"""
        if dry_run():
            return TunnelResult(True, "dry-run: PowerShell не выполнялся", script[:200])
        if not is_windows():
            return TunnelResult(False, "SoftEther L2TP настраивается клиентом SoftEther / nmcli",
                                "см. docs/client-linux.md")
        return _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                    timeout=90, secrets=(psk, password))

    def up(self) -> TunnelResult:
        if not is_windows():
            return _run(["nmcli", "connection", "up", self.conn])
        return _run(["rasdial", self.conn])

    def down(self) -> TunnelResult:
        if not is_windows():
            return _run(["nmcli", "connection", "down", self.conn])
        return _run(["rasdial", self.conn, "/disconnect"])


# --------------------------------------------------------------------------- #
# Нативный L2TP/IPsec (xl2tpd + strongSwan на сервере)
# --------------------------------------------------------------------------- #
class NativeL2tpTunnel:
    """Системный VPN Windows (RAS) — без стороннего ПО.

    Пароль передаётся в `rasdial` аргументом, поэтому он вырезается из любого
    текста результата (см. secrets). Маршрутизация — только подсеть сети
    (`-SplitTunneling:$true` + Add-VpnConnectionRoute), интернет-шлюз не нужен.
    """

    name = "l2tp-ipsec"

    def __init__(self, connection_name: str = "CSL-VPN",
                 routes: tuple[str, ...] = ("10.255.0.0/16",)):
        self.conn = connection_name
        self.routes = routes
        self._creds: tuple[str, str] = ("", "")

    def configure(self, *, host: str, username: str, password: str, psk: str,
                  routes: tuple[str, ...] | None = None) -> TunnelResult:
        self.routes = routes or self.routes
        self._creds = (username, password)
        if not is_windows():
            return self._configure_nmcli(host=host, username=username, password=password,
                                         psk=psk)
        if not is_admin():
            return TunnelResult(False, "Нужны права администратора",
                                "Создание VPN-подключения в Windows требует прав "
                                "администратора — перезапустите клиент от имени администратора")
        route_lines = "\n".join(
            f"Add-VpnConnectionRoute -ConnectionName $name -DestinationPrefix '{cidr}' "
            f"-PassThru -ErrorAction SilentlyContinue | Out-Null"
            for cidr in self.routes
        )
        script = f"""
$ErrorActionPreference = 'Stop'
$name = '{self.conn}'
$existing = Get-VpnConnection -Name $name -ErrorAction SilentlyContinue
if ($existing) {{ Remove-VpnConnection -Name $name -Force -ErrorAction SilentlyContinue }}
Add-VpnConnection -Name $name -ServerAddress '{host}' -TunnelType L2tp `
  -L2tpPsk '{psk}' -EncryptionLevel Required -AuthenticationMethod MSChapv2 `
  -RememberCredential -Force -SplitTunneling:$true
{route_lines}
Write-Output "vpn-profile-created"
"""
        res = _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                   timeout=120, secrets=(psk, password))
        if res.ok and "vpn-profile-created" not in res.message:
            # PowerShell мог вернуть предупреждения вместо нашего маркера.
            pass
        return res

    def _configure_nmcli(self, *, host: str, username: str, password: str, psk: str) -> TunnelResult:
        """Linux: NetworkManager + network-manager-l2tp."""
        if not shutil.which("nmcli"):
            return TunnelResult(False, "Не найден nmcli (NetworkManager)",
                                "sudo apt install network-manager-l2tp-gnome")
        cmd = [
            "nmcli", "connection", "add", "type", "vpn",
            "vpn-type", "org.freedesktop.NetworkManager.l2tp",
            "con-name", self.conn, "ifname", "--",
            "vpn.data",
            f"gateway={host}, user={username}, password-flags=0,"
            f" ipsec-enabled=yes, ipsec-psk={psk}, ipsec-ikev1-method=3des-sha1-modp1024",
            "vpn.secrets", f"password={password}, ipsec-psk={psk}",
        ]
        return _run(cmd, timeout=90, secrets=(psk, password))

    def up(self) -> TunnelResult:
        if not is_windows():
            return _run(["nmcli", "connection", "up", self.conn], timeout=120)
        if not is_admin():
            return TunnelResult(False, "Нужны права администратора",
                                "Подключение RAS требует прав администратора")
        username, password = self._creds
        if username and password:
            res = _run(["rasdial", self.conn, username, password], timeout=120,
                       secrets=(password,))
            if res.ok:
                return res
            # Часто первая попытка падает из-за «занятого» соединения — повторяем.
            _run(["rasdial", self.conn, "/disconnect"], timeout=30)
            return _run(["rasdial", self.conn, username, password], timeout=120,
                        secrets=(password,))
        return _run(["rasdial", self.conn], timeout=120)

    def down(self) -> TunnelResult:
        if not is_windows():
            return _run(["nmcli", "connection", "down", self.conn], timeout=60)
        return _run(["rasdial", self.conn, "/disconnect"], timeout=60)

    def stats(self) -> dict:
        """Статистика RAS-подключения (Windows): байты берём из `rasdial` не получится,
        поэтому используем Get-VpnConnection/Get-NetAdapterStatistics."""
        if not is_windows() or dry_run():
            return {}
        script = (f"$n = '{self.conn}'; "
                  "$c = Get-VpnConnection -Name $n -ErrorAction SilentlyContinue; "
                  "if (-not $c) { '' } else { "
                  "$a = Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*VPN*' -or "
                  "$_.Name -like '*CSL*' } | Select-Object -First 1; "
                  "if ($a) { $s = Get-NetAdapterStatistics -Name $a.Name; "
                  "\"$($s.ReceivedBytes)|$($s.SentBytes)\" } }")
        res = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                             capture_output=True, text=True, check=False)
        raw = (res.stdout or "").strip()
        if "|" not in raw:
            return {}
        rx, _, tx = raw.partition("|")
        try:
            return {"rx": int(rx), "tx": int(tx)}
        except ValueError:
            return {}


# --------------------------------------------------------------------------- #
# Фабрика
# --------------------------------------------------------------------------- #
def make_tunnel(protocol: str):
    """Создать объект туннеля по имени протокола."""
    if protocol == "wireguard":
        return WireGuardTunnel()
    if protocol in {"softether-sstp", "softether-udp", "softether-openvpn"}:
        return SoftEtherTunnel()
    if protocol == "softether-l2tp":
        return L2TPTunnel()
    if protocol == "l2tp-ipsec":
        return NativeL2tpTunnel()
    raise ValueError(f"Неизвестный протокол: {protocol}")


def platform_banner() -> str:
    return f"{platform.system()} {platform.release()} · Python {sys.version.split()[0]}"
