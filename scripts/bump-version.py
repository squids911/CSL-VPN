#!/usr/bin/env python3
"""Единое место повышения версии клиента и сервера.

Правка вручную рассинхронизирует номера: они лежат в runtime, метаданных
проекта, CI-переменных по умолчанию и описаниях workflow. Скрипт меняет все
места сразу и проверяет результат тем же кодом, что и релизный workflow.

    python3 scripts/bump-version.py 0.3.3            # выставить версию
    python3 scripts/bump-version.py --bump patch     # 0.3.2 -> 0.3.3
    python3 scripts/bump-version.py --bump minor     # 0.3.2 -> 0.4.0
    python3 scripts/bump-version.py --check          # только проверить согласованность
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")

# (файл, шаблон с единственной группой версии, сколько замен ожидается)
TARGETS = (
    ("client/cslvpn_client/settings.py", r'(CLIENT_VERSION\s*=\s*")(\d+\.\d+\.\d+)(")', 1),
    ("client/pyproject.toml", r'(?m)^(version\s*=\s*")(\d+\.\d+\.\d+)(")', 1),
    (".github/workflows/ci.yml", r'(CSLVPN_VERSION:-\$?\{?)(\d+\.\d+\.\d+)()', None),

)


def read_version() -> str:
    text = (ROOT / "client/cslvpn_client/settings.py").read_text(encoding="utf-8")
    match = re.search(r'CLIENT_VERSION\s*=\s*"(\d+\.\d+\.\d+)"', text)
    if not match:
        raise SystemExit("не найден CLIENT_VERSION в client/cslvpn_client/settings.py")
    return match.group(1)


def bump(current: str, part: str) -> str:
    major, minor, patch = (int(piece) for piece in current.split("."))
    if part == "major":
        major, minor, patch = major + 1, 0, 0
    elif part == "minor":
        minor, patch = minor + 1, 0
    else:
        patch += 1
    return f"{major}.{minor}.{patch}"


def apply(version: str) -> list[str]:
    if not VERSION_RE.fullmatch(version):
        raise SystemExit(f"версия должна быть числом X.Y.Z, получено: {version!r}")
    changed: list[str] = []
    for relative, pattern, expected in TARGETS:
        path = ROOT / relative
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        regex = re.compile(pattern)
        new_text, count = regex.subn(lambda m: m.group(1) + version + m.group(3), text)
        if expected is not None and count != expected:
            raise SystemExit(f"{relative}: ожидалось {expected} совпадений, найдено {count}")
        if new_text != text:
            path.write_text(new_text, encoding="utf-8")
            changed.append(f"{relative} ({count})")
    return changed


def consistency() -> list[str]:
    """Все места должны указывать один номер, иначе релиз снова разъедется."""
    version = read_version()
    problems: list[str] = []
    project = (ROOT / "client/pyproject.toml").read_text(encoding="utf-8")
    if not re.search(rf'(?m)^version\s*=\s*"{re.escape(version)}"', project):
        problems.append(f"client/pyproject.toml не совпадает с CLIENT_VERSION {version}")
    # В workflow не должно остаться зашитых версий: они берутся из кода.
    for name in (".github/workflows/ci.yml", ".github/workflows/installer.yml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for match in re.finditer(r'(?<![\w.])0\.[0-9]+\.[0-9]+(?![\w.])', text):
            problems.append(f"{name}: зашитая версия {match.group(0)} — "
                            "используйте scripts/bump-version.py --print")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Повышение версии CSL-VPN")
    parser.add_argument("version", nargs="?", help="выставить конкретную версию X.Y.Z")
    parser.add_argument("--bump", choices=("patch", "minor", "major"), help="повысить текущую версию")
    parser.add_argument("--check", action="store_true", help="только проверить согласованность")
    parser.add_argument("--print", dest="show", action="store_true", help="напечатать текущую версию")
    args = parser.parse_args(argv)

    current = read_version()
    if args.show:
        print(current)
        return 0
    if args.check:
        problems = consistency()
        for problem in problems:
            print(f"версии: {problem}", file=sys.stderr)
        if problems:
            return 1
        print(f"версии согласованы: {current}")
        return 0

    if args.bump:
        target = bump(current, args.bump)
    elif args.version:
        target = args.version
    else:
        parser.error("укажите версию, --bump или --check")
        return 2

    if target == current:
        print(f"версия уже {current}")
        return 0
    changed = apply(target)
    problems = consistency()
    for problem in problems:
        print(f"версии: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"версия: {current} -> {target}")
    for item in changed:
        print(f"  изменено: {item}")
    print("дальше: commit, push, затем workflow «Установщик Windows» с version=" + target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
