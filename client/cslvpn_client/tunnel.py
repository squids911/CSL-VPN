"""Управление туннелем на стороне клиента.

Реализации:
  * WireGuardTunnel     — wireguard.exe (Windows) / wg-quick (Linux);
  * ExitWireGuardTunnel — второй профиль той же сети с маршрутом 0.0.0.0/0
                          («выход в интернет через узел»).

Каждая сеть получает свои имена интерфейсов, поэтому клиент может держать
несколько туннелей одновременно.

Важные правила:
  * пароли и PSK никогда не попадают в текст ошибок/логов (см. `_redact`);
  * режим «шлюз не нужен»: маршрутизируются только адреса сети (split tunnel),
    никакого `0.0.0.0/0` через VPN;
  * dry-run (CSLVPN_DRY_RUN=1) пишет профили на диск, команды не выполняет.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from . import windows_network
from .settings import data_dir, is_linux, is_windows

# Ссылка на официальный клиент WireGuard для Windows (установщик показывает её,
# если клиент не найден).
WIREGUARD_WINDOWS_URL = "https://www.wireguard.com/install/"

# Кандидаты расположения wireguard.exe (MSI ставит в Program Files).
_WG_CANDIDATES = (
    r"C:\Program Files\WireGuard\wireguard.exe",
    r"C:\Program Files (x86)\WireGuard\wireguard.exe",
)

# Журнал команд туннеля (подключается ядром); секреты вырезаются до записи.
_logger = None


def set_tunnel_logger(log) -> None:
    global _logger
    _logger = log


def _log(level: str, message: str, secrets: tuple[str, ...] = ()) -> None:
    if _logger is None:
        return
    text = _redact(message, secrets)
    getattr(_logger, {"DEBUG": "debug_", "INFO": "info", "WARN": "warn", "ERROR": "error"}[level])(
        "tunnel", text)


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


def hidden_subprocess_kwargs() -> dict:
    """Параметры subprocess, скрывающие консольное окно дочернего процесса на Windows.

    Клиент собран как GUI-приложение (--windowed, без консоли), но каждый запуск
    консольной утилиты (ping, netsh, route, rasdial, wg, vpncmd, powershell) без этих
    флагов на Windows на мгновение показывает чёрное окно терминала. Флаг
    CREATE_NO_WINDOW не даёт процессу создать консоль; на GUI-окна дочерних
    приложений (mstsc, установщики) он не влияет.
    """
    if os.name != "nt":
        return {}
    kwargs: dict = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
    if startupinfo_cls is not None:
        info = startupinfo_cls()
        info.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
        info.wShowWindow = 0  # SW_HIDE
        kwargs["startupinfo"] = info
    return kwargs


def _run(cmd: list[str], *, input_text: str | None = None, timeout: int = 60,
         secrets: tuple[str, ...] = ()) -> TunnelResult:
    if dry_run():
        _log("DEBUG", "dry-run: " + " ".join(cmd), secrets)
        return TunnelResult(True, "dry-run: команда не выполнялась",
                            _redact(" ".join(cmd), secrets))
    _log("DEBUG", "$ " + " ".join(cmd), secrets)
    try:
        res = subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                             timeout=timeout, check=False, **hidden_subprocess_kwargs())
    except FileNotFoundError:
        _log("ERROR", f"не найден исполняемый файл: {cmd[0]}")
        return TunnelResult(False, f"Не найден исполняемый файл: {cmd[0]}")
    except subprocess.TimeoutExpired:
        _log("ERROR", "команда не завершилась вовремя: " + " ".join(cmd))
        return TunnelResult(False, "Команда не завершилась вовремя",
                            _redact(" ".join(cmd), secrets))
    ok = res.returncode == 0
    text = (res.stdout or "").strip() if ok else (res.stderr or res.stdout or "").strip()
    _log("INFO" if ok else "ERROR",
         f"rc={res.returncode}: {_redact((text or '')[-300:], secrets)}", secrets)
    return TunnelResult(ok, _redact(text[-500:], secrets), _redact(" ".join(cmd), secrets))


def _powershell(script: str, timeout: int = 30) -> str:
    """Запускает PowerShell и возвращает stdout (пусто при ошибке)."""
    if dry_run():
        return ""
    try:
        res = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                             capture_output=True, text=True, timeout=timeout, check=False,
                             **hidden_subprocess_kwargs())
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""
    return (res.stdout or "").strip()


def tunnel_key(slug: str) -> str:
    """Короткое уникальное имя ресурса для сети: `test-1a2b`.

    Имена интерфейсов и служб ограничены по длине, а slug сети может быть любым
    (кириллица, пробелы), поэтому добавляем 4 hex-символа от полного slug.
    """
    base = re.sub(r"[^a-z0-9]+", "-", (slug or "net").lower()).strip("-")[:12] or "net"
    digest = hashlib.sha1((slug or "net").encode("utf-8")).hexdigest()[:4]
    return f"{base}-{digest}"


def adapter_stats(name: str) -> dict:
    """Счётчики трафика сетевого адаптера: {"rx":…, "tx":…}."""
    if dry_run() or not name:
        return {}
    if is_windows():
        return windows_network.adapter_stats(name)
    base = Path("/sys/class/net") / name / "statistics"
    try:
        return {"rx": int((base / "rx_bytes").read_text()),
                "tx": int((base / "tx_bytes").read_text())}
    except (OSError, ValueError):
        return {}


def adapter_ip(name: str) -> str:
    """IPv4-адрес адаптера (нужен для привязки слушателя теста скорости)."""
    if dry_run() or not name:
        return ""
    if is_windows():
        raw = _powershell(
            f"(Get-NetIPAddress -InterfaceAlias '{name}' -AddressFamily IPv4 "
            "-ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress")
        return raw.strip().splitlines()[0].strip() if raw.strip() else ""
    try:
        res = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", name],
                             capture_output=True, text=True, timeout=10, check=False,
                             **hidden_subprocess_kwargs())
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""
    match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", res.stdout or "")
    return match.group(1) if match else ""


def adapter_exists(name: str) -> bool:
    if dry_run():
        return True
    if is_windows():
        return windows_network.adapter_luid(name) is not None
    return (Path("/sys/class/net") / name).exists()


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

    def __init__(self, slug: str = "", iface: str | None = None):
        self.slug = slug
        self.iface = iface or (f"cslvpn-{tunnel_key(slug)}" if slug else "cslvpn")
        self.dir = data_dir() / "wireguard"
        self.dir.mkdir(parents=True, exist_ok=True)

    @property
    def interface_name(self) -> str:
        return self.iface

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
            # Служба с тем же именем могла остаться от прошлого подключения —
            # снимаем её, чтобы поднять туннель с актуальным конфигом.
            _run([exe, "/uninstalltunnelservice", self.iface])
            if not dry_run():
                # Удаление Windows-службы асинхронно. Без ожидания повторная
                # установка иногда получает «Tunnel already installed and running».
                deadline = time.monotonic() + 15.0
                try:
                    while windows_network.service_exists(f"WireGuardTunnel${self.iface}"):
                        if time.monotonic() >= deadline:
                            return TunnelResult(False, "Служба WireGuard ещё удаляется; "
                                                "закройте её менеджер и попробуйте снова")
                        time.sleep(0.2)
                except OSError as exc:
                    return TunnelResult(False, f"Не удалось проверить службу WireGuard: {exc}")
            return _run([exe, "/installtunnelservice", str(path)])
        if not dry_run() and not shutil.which("wg-quick"):
            return TunnelResult(False, "Не установлен wireguard-tools",
                                "sudo apt install wireguard-tools  |  sudo dnf install wireguard-tools")
        res = _run(["wg-quick", "down", str(path)])
        if not res.ok:
            _log("DEBUG", "wg-quick down: туннель не был поднят")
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
        """Трафик и время последнего handshake (если доступен `wg show`)."""
        if dry_run():
            return {}
        # Windows: use IP Helper counters without periodically spawning wg.exe.
        if is_windows():
            return adapter_stats(self.iface)
        cmd = ["wg", "show", self.iface, "dump"] if shutil.which("wg") else None
        if not cmd:
            return adapter_stats(self.iface)
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10,
                             **hidden_subprocess_kwargs())
        if res.returncode != 0:
            return adapter_stats(self.iface)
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

    def alive(self) -> bool:
        return adapter_exists(self.iface)


class ExitWireGuardTunnel(WireGuardTunnel):
    """Второй туннель той же сети: маршрут 0.0.0.0/0 через узел сервера.

    Отдельный интерфейс (`cslvpn-<slug>-exit`), потому что WireGuard-Windows не
    позволяет менять AllowedIPs у работающей службы — проще поднять второй
    профиль и держать его рядом с сетевым. Выключается одной кнопкой в меню.
    """

    name = "wireguard-exit"

    def __init__(self, slug: str = "", iface: str | None = None):
        key = tunnel_key(slug) if slug else ""
        super().__init__(slug, iface or (f"cslvpn-{key}-exit" if key else "cslvpn-exit"))


# --------------------------------------------------------------------------- #
# Фабрика
# --------------------------------------------------------------------------- #
def make_tunnel(protocol: str, slug: str = ""):
    """Создать объект туннеля по имени профиля (и сети — для уникальных имён).

    В продукте два профиля, оба WireGuard: сетевой и «выход в интернет через
    узел». Любое другое имя протокола — ошибка, а не тихий откат.
    """
    if protocol == "wireguard":
        return WireGuardTunnel(slug)
    if protocol == "wireguard-exit":
        return ExitWireGuardTunnel(slug)
    raise ValueError(f"Протокол {protocol!r} не поддерживается: в CSL-VPN только WireGuard")


def protocol_label(protocol: str) -> str:
    return {
        "wireguard": "WireGuard",
        "wireguard-exit": "WireGuard · выход в интернет",
    }.get(protocol, protocol or "—")


def platform_banner() -> str:
    return f"{platform.system()} {platform.release()} · Python {sys.version.split()[0]}"


def _json_loads(text: str):  # маленький помощник для PowerShell-вывода
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None
