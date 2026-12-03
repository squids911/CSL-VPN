"""Локальные настройки клиента и состояние между запусками."""
from __future__ import annotations

import json
import os
import platform
import sys
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

APP_NAME = "CSL-VPN"

# Каталог протоколов (единый для GUI и CLI; порядок = порядок в интерфейсе).
PROTOCOLS = [
    ("wireguard", "WireGuard (UDP) — максимальная скорость"),
    ("softether-sstp", "SSTP (TLS) — обход блокировок DPI"),
    ("softether-l2tp", "L2TP/IPsec (SoftEther) + IPsec PSK"),
    ("l2tp-ipsec", "L2TP/IPsec (нативный, сервер xl2tpd)"),
    ("softether-openvpn", "OpenVPN (SoftEther)"),
    ("softether-udp", "SoftEther UDP — низкая задержка"),
]
DEFAULT_SERVER = os.getenv("CSLVPN_SERVER", "https://v.csl.by")


def is_windows() -> bool:
    return sys.platform.startswith("win")


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_macos() -> bool:
    return sys.platform == "darwin"


def data_dir() -> Path:
    """Каталог для профилей и состояния.

    Windows: %ProgramData%\\CSL-VPN (системный), Linux/macOS: /etc/cslvpn-client
    при установке пакетом, иначе ~/.config/cslvpn-client (пользовательский режим).
    """
    override = os.getenv("CSLVPN_CLIENT_DATA")
    if override:
        return Path(override)
    if is_windows():
        base = os.getenv("ProgramData", r"C:\ProgramData")
        return Path(base) / "CSL-VPN"
    system_path = Path("/etc/cslvpn-client")
    if os.geteuid() == 0 or os.access(system_path, os.W_OK):
        return system_path
    return Path(os.getenv("XDG_CONFIG_HOME", Path.home() / ".config")) / "cslvpn-client"


def platform_os() -> str:
    if is_windows():
        return "windows"
    if is_macos():
        return "macos"
    return "linux"


def platform_arch() -> str:
    machine = platform.machine().lower()
    return "arm64" if machine in {"aarch64", "arm64"} else "x64"


def device_id() -> str:
    """Стабильный идентификатор устройства (HWID)."""
    raw = ""
    if is_windows():
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                raw = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except Exception:  # noqa: BLE001
            raw = ""
    elif is_linux():
        for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = Path(candidate).read_text().strip()
                break
            except OSError:
                continue
    if not raw:
        raw = platform.node() + platform.machine()
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"cslvpn:{raw}"))


def hostname() -> str:
    name = platform.node() or "device"
    return name.split(".")[0][:63]


@dataclass
class ClientState:
    server: str = DEFAULT_SERVER
    invite_token: str = ""
    master_password: str = ""       # не сохраняем; поле для однократного ввода
    platform: str = "desktop"       # desktop | android (Android-обвязка)
    # результат регистрации
    member_id: int | None = None
    agent_token: str = ""
    network_slug: str = ""
    network_name: str = ""
    vpn_ip: str = ""
    protocol: str = "wireguard"
    network_cidr: str = ""          # подсеть сети: единственный маршрут по умолчанию
    extra_routes: str = ""          # доп. маршруты через VPN (через запятую), без 0.0.0.0/0
    configs: dict = field(default_factory=dict)
    email: str = ""
    protocol_info: dict = field(default_factory=dict)
    auto_connect: bool = False
    last_error: str = ""

    def save(self, path: Path | None = None) -> Path:
        target = path or (data_dir() / "client.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        data["master_password"] = ""  # секрет не хранится на диске
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    @classmethod
    def load(cls, path: Path | None = None) -> "ClientState":
        target = path or (data_dir() / "client.json")
        if not target.exists():
            return cls()
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls()
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

    @property
    def enrolled(self) -> bool:
        return bool(self.member_id and self.agent_token)
