"""Проверка и установка обновлений клиента.

Сервер знает актуальную версию по каталогу выгрузки (GET /api/v1/client-version)
и раздаёт установщики по постоянным ссылкам /download/latest/<тип>. Клиент
сравнивает версии, скачивает установщик и запускает мастер — ссылка всегда
ведёт на свежую сборку, поэтому версия в имени файла не важна.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .settings import CLIENT_VERSION, is_windows


def parse_version(text: str) -> tuple[int, ...]:
    """'0.3.0' → (0, 3, 0); нечисловое → ()."""
    nums = re.findall(r"\d+", text or "")
    return tuple(int(n) for n in nums[:4]) if nums else ()


def is_newer(remote: str, current: str = CLIENT_VERSION) -> bool:
    """True, если версия на сервере новее локальной."""
    remote_v, current_v = parse_version(remote), parse_version(current)
    if not remote_v or not current_v:
        return False
    # выравниваем длину: 0.3 == 0.3.0
    size = max(len(remote_v), len(current_v))
    return remote_v + (0,) * (size - len(remote_v)) > current_v + (0,) * (size - len(current_v))


@dataclass
class UpdateInfo:
    """Результат проверки обновления."""

    available: bool
    version: str          # версия на сервере (может совпадать с текущей)
    current: str
    url: str = ""         # абсолютная ссылка на установщик (Windows) или пакет
    size: int = 0
    error: str = ""

    @property
    def summary(self) -> str:
        if self.error:
            return f"Не удалось проверить обновление: {self.error}"
        if self.available:
            return f"Доступна новая версия: {self.current} → {self.version}"
        return f"Установлена актуальная версия {self.current}"


def check(api, current: str = CLIENT_VERSION) -> UpdateInfo:
    """Спрашивает у сервера актуальную версию клиента."""
    try:
        data = api.client_version()
    except Exception as exc:  # noqa: BLE001 — ApiError или сеть
        return UpdateInfo(False, "", current, error=str(exc))
    version = str(data.get("version") or "")
    downloads = data.get("downloads") or {}
    # на Windows ставим Setup.exe (мастер), на Linux — пакет под дистрибутив
    if is_windows():
        choice = downloads.get("windows-setup") or {}
    else:
        choice = downloads.get("linux-deb") or downloads.get("linux-rpm") or {}
    url = str(choice.get("url") or "")
    if url and url.startswith("/"):
        url = api.base_url.rstrip("/") + url
    return UpdateInfo(
        available=is_newer(version, current),
        version=version,
        current=current,
        url=url,
        size=int(choice.get("bytes") or 0),
    )


def download(url: str, progress=None) -> Path:
    """Скачивает установщик во временный каталог; progress(done_bytes, total)."""
    import urllib.request

    name = url.rstrip("/").rsplit("/", 1)[-1] or "cslvpn-update"
    # имя из ссылки постоянное (latest/...) — добавляем нормальное расширение
    if is_windows() and not name.lower().endswith(".exe"):
        name = "CSL-VPN-Setup-latest.exe"
    dest = Path(tempfile.gettempdir()) / name
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 — наш сервер
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        with dest.open("wb") as fh:
            while True:
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                if progress is not None:
                    progress(done, total)
    return dest


def launch_installer(path: Path) -> None:
    """Запускает мастер установки (Windows) или открывает папку с пакетом (Linux)."""
    path = Path(path)
    if is_windows():
        # os.startfile = ShellExecute: установщик сам запросит UAC и закроет клиент
        os.startfile(str(path))  # noqa: S606
        return
    if sys.platform == "darwin":
        subprocess.Popen(["open", "-R", str(path)])
        return
    subprocess.Popen(["xdg-open", str(path.parent)])
