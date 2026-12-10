"""Каталог сборок клиента: классификация файлов и «актуальные» ссылки.

Установщики собирает CI и выкладывает в каталог выгрузки
(`settings.downloads_dir`) с версией в имени: `CSL-VPN-Setup-0.2.0.exe`,
`cslvpn-client_0.2.0_amd64.deb` и т.д. Страницы `/install` и `/download`
не должны зависеть от конкретной версии: этот модуль находит для каждого
типа артефакта самый свежий файл, а публичный маршрут
`/download/latest/<тип>` отдаёт редирект на него — ссылка постоянная,
содержимое всегда актуальное.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# Типы артефактов (ключ = <тип> в /download/latest/<тип>). Порядок шаблонов
# важен: сначала более специфичные (Setup-0.2.0.exe не должен попасть в «portable»).
_PATTERNS: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("windows-setup", re.compile(r"^CSL-VPN-Setup-(?P<ver>\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]+)?)\.exe$", re.IGNORECASE)),
    ("windows-msi", re.compile(r"^CSL-VPN-Client-(?P<ver>\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]+)?)-x64\.msi$", re.IGNORECASE)),
    ("linux-deb", re.compile(r"^cslvpn-client_(?P<ver>\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]+)?)_amd64\.deb$", re.IGNORECASE)),
    ("linux-rpm", re.compile(r"^cslvpn-client-(?P<ver>\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]+)?)-\d+[^/]*\.rpm$", re.IGNORECASE)),
    ("windows-portable", re.compile(r"^CSL-VPN\.exe$", re.IGNORECASE)),
)

# Человекочитаемые названия и порядок показа на страницах.
KIND_TITLES: dict[str, str] = {
    "windows-setup": "Windows · установщик Setup.exe",
    "windows-msi": "Windows · пакет MSI (для GPO/SCCM)",
    "windows-portable": "Windows · портативный CSL-VPN.exe",
    "linux-deb": "Ubuntu/Debian · пакет .deb",
    "linux-rpm": "Rocky/Fedora · пакет .rpm",
}
KIND_ORDER: tuple[str, ...] = (
    "windows-setup", "linux-deb", "linux-rpm", "windows-portable", "windows-msi",
)

LATEST_PREFIX = "/download/latest"


@dataclass(frozen=True)
class Artifact:
    """Один файл сборки клиента из каталога выгрузки."""

    kind: str
    name: str
    version: tuple[int, ...] | None  # None — файл без версии в имени (портативный exe)
    version_text: str
    size: int
    mtime: float
    path: Path

    @property
    def sort_key(self) -> tuple[tuple[int, ...], float]:
        # свежесть = (версия, mtime): сначала новые версии, при равенстве — свежий файл
        return (self.version or (0,), self.mtime)


def _parse_version(text: str | None) -> tuple[int, ...] | None:
    if not text:
        return None
    nums = re.findall(r"\d+", text)
    return tuple(int(n) for n in nums) if nums else None


def classify(name: str) -> tuple[str, tuple[int, ...] | None, str] | None:
    """Определяет тип артефакта по имени файла → (тип, версия, текст версии)."""
    for kind, pattern in _PATTERNS:
        match = pattern.match(name)
        if match:
            ver_text = match.groupdict().get("ver") or ""
            return kind, _parse_version(ver_text), ver_text
    return None


def scan(directory: Path) -> list[Artifact]:
    """Все распознанные сборки в каталоге (неизвестные файлы пропускаются)."""
    found: list[Artifact] = []
    try:
        entries = sorted(directory.glob("*"))
    except OSError:
        return found
    for p in entries:
        if not p.is_file() or p.name.startswith("."):
            continue
        info = classify(p.name)
        if info is None:
            continue
        kind, version, ver_text = info
        try:
            stat = p.stat()
        except OSError:
            continue
        found.append(Artifact(kind=kind, name=p.name, version=version,
                              version_text=ver_text, size=stat.st_size,
                              mtime=stat.st_mtime, path=p))
    return found


def latest(directory: Path) -> dict[str, Artifact]:
    """Самый свежий файл каждого типа: {тип: Artifact}."""
    best: dict[str, Artifact] = {}
    for artifact in scan(directory):
        current = best.get(artifact.kind)
        if current is None or artifact.sort_key > current.sort_key:
            best[artifact.kind] = artifact
    return best


def resolve(directory: Path, kind: str) -> Artifact | None:
    """Актуальный файл заданного типа (для маршрута /download/latest/<тип>)."""
    if kind not in KIND_TITLES:
        return None
    return latest(directory).get(kind)
