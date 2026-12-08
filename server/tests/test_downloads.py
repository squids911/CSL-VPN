"""Тесты каталога сборок клиента и постоянных ссылок /download/latest/<тип>."""
import os
import time
from pathlib import Path

import pytest

from cslvpn.config import settings
from cslvpn.downloads import (KIND_ORDER, KIND_TITLES, classify, latest, resolve, scan)

# версии специально «из будущего», чтобы не пересечься с реальными файлами
V_OLD = "9.9.1"
V_NEW = "9.9.2"


@pytest.fixture()
def artifacts():
    """Кладёт поддельные сборки двух версий в каталог выгрузки и убирает за собой."""
    directory = settings.downloads_dir
    directory.mkdir(parents=True, exist_ok=True)
    names = [
        f"CSL-VPN-Setup-{V_OLD}.exe",
        f"CSL-VPN-Setup-{V_NEW}.exe",
        f"CSL-VPN-Client-{V_OLD}-x64.msi",
        f"CSL-VPN-Client-{V_NEW}-x64.msi",
        f"cslvpn-client_{V_NEW}_amd64.deb",
        f"cslvpn-client-{V_NEW}-1.el9.noarch.rpm",
        "CSL-VPN.exe",
        "посторонний файл.txt",
    ]
    created = []
    for i, name in enumerate(names):
        path = directory / name
        path.write_bytes(f"fake-{name}".encode())
        # старые версии делаем «свежее» по mtime — выбор обязан идти по номеру версии
        os.utime(path, (time.time() - (10 - i) * 60,) * 2)
        created.append(path)
    try:
        yield directory
    finally:
        for path in created:
            path.unlink(missing_ok=True)


class TestClassify:
    def test_known_names(self):
        assert classify("CSL-VPN-Setup-0.2.0.exe") == ("windows-setup", (0, 2, 0), "0.2.0")
        assert classify("CSL-VPN-Client-0.10.0-x64.msi") == ("windows-msi", (0, 10, 0), "0.10.0")
        assert classify("cslvpn-client_1.0.0_amd64.deb") == ("linux-deb", (1, 0, 0), "1.0.0")
        assert classify("cslvpn-client-0.2.0-1.el9.noarch.rpm") == ("linux-rpm", (0, 2, 0), "0.2.0")
        assert classify("CSL-VPN.exe") == ("windows-portable", None, "")

    def test_unknown_names(self):
        for name in ("readme.txt", "CSL-VPN-Setup.exe", "setup-0.2.0.exe",
                     "cslvpn-client_0.2_amd64.deb", ".hidden", "CSL-VPN.exe.exe"):
            assert classify(name) is None, name

    def test_every_kind_has_title(self):
        assert set(KIND_TITLES) == set(KIND_ORDER)


class TestLatest:
    def test_picks_highest_version_not_mtime(self, artifacts):
        best = latest(artifacts)
        assert best["windows-setup"].name == f"CSL-VPN-Setup-{V_NEW}.exe"
        assert best["windows-msi"].name == f"CSL-VPN-Client-{V_NEW}-x64.msi"
        assert best["linux-deb"].version_text == V_NEW
        assert best["linux-rpm"].version_text == V_NEW
        assert best["windows-portable"].name == "CSL-VPN.exe"

    def test_scan_skips_unknown(self, artifacts):
        names = {a.name for a in scan(artifacts)}
        assert "посторонний файл.txt" not in names

    def test_resolve_unknown_kind(self, artifacts):
        assert resolve(artifacts, "windows-zip") is None

    def test_empty_dir(self, tmp_path):
        assert latest(tmp_path) == {}
        assert resolve(tmp_path, "windows-setup") is None
        assert scan(tmp_path / "нет-каталога") == []


class TestLatestEndpoint:
    def test_redirects_to_newest(self, client, artifacts):
        r = client.get("/download/latest/windows-setup", follow_redirects=False)
        assert r.status_code == 302
        assert r.headers["location"] == f"/download/CSL-VPN-Setup-{V_NEW}.exe"
        # по редиректу — сам файл
        r = client.get("/download/latest/windows-setup")
        assert r.status_code == 200
        assert r.content == f"fake-CSL-VPN-Setup-{V_NEW}.exe".encode()
        assert f'filename="CSL-VPN-Setup-{V_NEW}.exe"' in r.headers["content-disposition"]

    def test_all_kinds(self, client, artifacts):
        expected = {
            "windows-setup": f"CSL-VPN-Setup-{V_NEW}.exe",
            "windows-msi": f"CSL-VPN-Client-{V_NEW}-x64.msi",
            "linux-deb": f"cslvpn-client_{V_NEW}_amd64.deb",
            "linux-rpm": f"cslvpn-client-{V_NEW}-1.el9.noarch.rpm",
            "windows-portable": "CSL-VPN.exe",
        }
        for kind, name in expected.items():
            r = client.get(f"/download/latest/{kind}", follow_redirects=False)
            assert r.status_code == 302, kind
            assert r.headers["location"] == f"/download/{name}", kind

    def test_unknown_kind_404(self, client, artifacts):
        assert client.get("/download/latest/windows-zip").status_code == 404

    def test_missing_artifact_404(self, client, tmp_path):
        # Settings — замороженный dataclass: подменяем каталог через object.__setattr__
        original = settings.downloads_dir
        object.__setattr__(settings, "downloads_dir", tmp_path)
        try:
            r = client.get("/download/latest/linux-deb")
            assert r.status_code == 404 and "ещё не выложена" in r.text
        finally:
            object.__setattr__(settings, "downloads_dir", original)

    def test_public_access_without_login(self, client, artifacts):
        # /download/latest/... должен отдавать без авторизации (как и /download/<файл>)
        fresh = client  # TestClient без логина
        r = fresh.get("/download/latest/linux-deb", follow_redirects=False)
        assert r.status_code == 302


class TestPages:
    def test_install_page_uses_latest_links(self, client, artifacts):
        r = client.get("/install")
        assert r.status_code == 200
        assert "/download/latest/windows-setup" in r.text
        assert "/download/latest/windows-msi" not in r.text
        assert "OpenVPN и SoftEther UDP пока не поддерживаются" in r.text
        assert "/download/latest/linux-deb" in r.text
        assert "/download/latest/linux-rpm" in r.text
        # версия берётся из свежего файла, а не из CSLVPN_CLIENT_VERSION
        assert f"v{V_NEW}" in r.text
        # старых жёстких ссылок с версией из настроек больше нет
        assert "CSL-VPN-Setup-0.1.0.exe" not in r.text

    def test_install_page_without_artifacts(self, client):
        r = client.get("/install")
        assert r.status_code == 200
        assert "/download/latest/windows-setup" in r.text  # ссылка есть всегда

    def test_admin_download_page(self, admin_client, artifacts):
        r = admin_client.get("/download")
        assert r.status_code == 200
        assert "/download/latest/windows-setup" in r.text
        assert f"CSL-VPN-Setup-{V_NEW}.exe" in r.text
        assert "актуальная" in r.text
        assert f"v{V_NEW}" in r.text
