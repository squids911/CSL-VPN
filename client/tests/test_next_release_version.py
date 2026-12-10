"""Правило «каждый релиз — новый номер»: выложенную версию переиспользовать нельзя."""
from __future__ import annotations

import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "next_release_version",
    Path(__file__).resolve().parents[2] / "scripts" / "next-release-version.py")
next_release_version = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(next_release_version)  # type: ignore[union-attr]


def test_same_version_as_published_is_bumped():
    assert next_release_version.next_version("0.3.6", [(0, 3, 6)]) == "0.3.7"


def test_code_ahead_of_published_is_used():
    assert next_release_version.next_version("0.3.9", [(0, 3, 6)]) == "0.3.9"


def test_nothing_published():
    assert next_release_version.next_version("1.2.3", []) == "1.2.3"


def test_max_of_several_artifacts():
    assert next_release_version.next_version("0.3.6", [(0, 3, 4), (0, 3, 5), (0, 3, 6)]) == "0.3.7"


def test_parse_from_real_file_names():
    assert next_release_version._parse("CSL-VPN-Setup-0.3.6.exe") == (0, 3, 6)
    assert next_release_version._parse("cslvpn-client-0.3.5-1.noarch.rpm") == (0, 3, 5)
    assert next_release_version._parse("CSL-VPN.exe") is None
