#!/usr/bin/env python3
"""Следующая версия для новой сборки.

Правило пользователя: каждый релиз — новый номер. Номер нельзя брать «как в
коде», если эта версия уже выложена: тогда две разные сборки получат одно имя.

Скрипт смотрит, что уже лежит в каталоге выгрузки (и в last-build.txt), берёт
максимум из «версия в коде» и «выложенная + 1 patch» и печатает результат.

    python3 scripts/next-release-version.py            # напечатать версию
    python3 scripts/next-release-version.py --apply    # записать её в код
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util

_SPEC = importlib.util.spec_from_file_location(
    "bump_version", Path(__file__).resolve().parent / "bump-version.py")
bump_version = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(bump_version)  # type: ignore[union-attr]

DOWNLOADS = Path("/var/lib/cslvpn/downloads")
LAST_BUILD = Path("/opt/cslvpn-build/last-build.txt")
PATTERN = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _parse(text: str) -> tuple[int, int, int] | None:
    m = PATTERN.search(text)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def published_versions(downloads: Path = DOWNLOADS) -> list[tuple[int, int, int]]:
    """Версии, которые уже выложены пользователям."""
    found: list[tuple[int, int, int]] = []
    if downloads.is_dir():
        for path in downloads.iterdir():
            if path.is_file() and (path.suffix in {".exe", ".deb", ".rpm", ".msi"}
                                   or path.name.startswith("SHA256-")):
                version = _parse(path.name)
                if version:
                    found.append(version)
    if LAST_BUILD.is_file():
        version = _parse(LAST_BUILD.read_text(encoding="utf-8", errors="ignore"))
        if version:
            found.append(version)
    return found


def next_version(current: str, published: list[tuple[int, int, int]]) -> str:
    """Версия для новой сборки: не меньше текущей и строго новее выложенных."""
    code = _parse(current)
    if code is None:
        raise SystemExit(f"не разобрать версию в коде: {current!r}")
    newest = max(published, default=(0, 0, 0))
    if code > newest:
        return "%d.%d.%d" % code
    major, minor, patch = newest
    return f"{major}.{minor}.{patch + 1}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true",
                        help="записать версию в client/cslvpn_client/settings.py и pyproject.toml")
    parser.add_argument("--downloads", type=Path, default=DOWNLOADS)
    args = parser.parse_args(argv)

    current = bump_version.read_version()
    published = published_versions(args.downloads)
    target = next_version(current, published)
    print(target)
    if args.apply and target != current:
        changed = bump_version.apply(target)
        print(f"версия {current} -> {target}: {', '.join(changed)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
