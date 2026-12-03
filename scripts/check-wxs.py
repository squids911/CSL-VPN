#!/usr/bin/env python3
"""Проверка WiX-файла MSI: ссылки на файлы и Features без проверки компилятором.

WiX v4 не умеет собираться без Windows, но 95 % ошибок — это ссылки на
несуществующие файлы (`Source="redist\\wireguard-amd64.msi"`, отсутствующий
`CSL-VPN.exe` или иконка) и `ComponentRef` на несуществующий `Component`.
Этот скрипт ловит их на Linux — до того, как сборка упадёт в GitHub Actions.

Запуск: python3 scripts/check-wxs.py
"""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NS = {"wix": "http://wixtoolset.org/schemas/v4/wxs"}

# Файлы, которые создаёт сборка (PyInstaller) или скачивает build-client-windows.ps1.
GENERATED = {
    "CSL-VPN.exe": "создаётся PyInstaller (scripts/build-client-windows.ps1)",
    r"redist\wireguard-amd64.msi": "скачивается из packaging/windows/deps.json",
    r"redist\softether-client.zip": "скачивается из packaging/windows/deps.json",
}


def rel(tag: str) -> str:
    return f"{{{NS['wix']}}}{tag}"


def check_file(path: Path) -> list[str]:
    problems: list[str] = []
    if not path.exists():
        return [f"нет файла {path}"]

    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        return [f"{path.name}: не разбирается как XML: {exc}"]

    root = tree.getroot()
    base = path.parent

    components = {el.get("Id") for el in root.iter(rel("Component")) if el.get("Id")}
    features = list(root.iter(rel("Feature")))

    # 1. ComponentRef / FeatureRef должны существовать
    for ref in root.iter(rel("ComponentRef")):
        cid = ref.get("Id")
        if cid not in components:
            problems.append(f"ComponentRef Id={cid!r}: такого Component нет")
    for ref in list(root.iter(rel("FeatureRef"))) + list(root.iter(rel("FeatureGroupRef"))):
        fid = ref.get("Id")
        if not any(f.get("Id") == fid for f in features):
            problems.append(f"FeatureRef Id={fid!r}: такой Feature нет")

    # 2. Source у File/Icon должен существовать или быть сгенерированным
    for el in list(root.iter(rel("File"))) + list(root.iter(rel("Icon"))):
        src = el.get("Source")
        if not src:
            continue
        normalized = src.replace("/", "\\")
        if normalized in GENERATED:
            continue
        target = base / normalized
        if not target.exists():
            problems.append(f"Source={src!r}: файла нет ({target})")

    # 3. У каждого Component должен быть KeyPath (File или RegistryValue)
    for comp in root.iter(rel("Component")):
        has_key = any(True for _ in comp.iter(rel("File"))) or any(
            True for _ in comp.iter(rel("RegistryValue"))
        )
        if not has_key:
            problems.append(f"Component Id={comp.get('Id')!r}: нет KeyPath (File/RegistryValue)")

    # 4. CustomAction с FileRef должен ссылаться на существующий File Id
    file_ids = {el.get("Id") for el in root.iter(rel("File"))}
    for ca in root.iter(rel("CustomAction")):
        fref = ca.get("FileRef")
        if fref and fref not in file_ids:
            problems.append(f"CustomAction Id={ca.get('Id')!r}: FileRef={fref!r} не найден")

    return problems


def main() -> int:
    targets = [ROOT / "packaging/windows/cslvpn-client.wxs"]
    problems: list[str] = []
    for target in targets:
        problems += check_file(target)

    # дефолтная версия в wxs не должна расходиться с build-скриптом
    build = (ROOT / "scripts/build-client-windows.ps1").read_text(encoding="utf-8-sig")
    if "-Version 0.1.0" in build and "0.1.0" not in targets[0].read_text(encoding="utf-8"):
        problems.append("версия по умолчанию в сборке и в .wxs расходятся")

    if problems:
        for p in problems:
            print(f"ОШИБКА: {p}")
        return 1

    tree = ET.parse(targets[0])
    root = tree.getroot()
    files = [el.get("Source") for el in root.iter(rel("File"))]
    print(f"WiX: OK — {len(list(root.iter(rel('Component'))))} компонентов, "
          f"{len(list(root.iter(rel('Feature'))))} фич, файлов: {len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
