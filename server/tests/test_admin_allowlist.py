"""Белый список подсетей для доступа к панели управления."""
import ipaddress

import pytest

from cslvpn import main as main_module


@pytest.fixture()
def allowlist(monkeypatch):
    """Подменяет список разрешённых подсетей на время теста."""

    def _set(*cidrs: str) -> None:
        monkeypatch.setattr(
            main_module, "ADMIN_ALLOWED_NETS",
            [ipaddress.ip_network(c, strict=False) for c in cidrs],
        )

    return _set


class TestAdminAllowlist:
    def test_disabled_when_empty(self, client):
        assert main_module.ADMIN_ALLOWED_NETS == []
        assert client.get("/login").status_code == 200

    def test_foreign_ip_blocked(self, client, allowlist):
        allowlist("10.254.100.0/24")
        h = {"X-Forwarded-For": "8.8.8.8"}
        assert client.get("/login", headers=h).status_code == 403
        assert client.get("/", headers=h, follow_redirects=False).status_code == 403
        assert client.get("/api/admin/overview", headers=h).status_code == 403
        assert client.get("/api/docs", headers=h).status_code == 403

    def test_allowed_ip_passes(self, client, allowlist):
        allowlist("10.254.100.0/24", "192.168.88.0/24")
        assert client.get("/login", headers={"X-Forwarded-For": "10.254.100.5"}).status_code == 200
        assert client.get("/login", headers={"X-Forwarded-For": "192.168.88.7"}).status_code == 200

    def test_spoofed_leftmost_header_ignored(self, client, allowlist):
        allowlist("10.254.100.0/24")
        # клиент подделал левую часть, прокси дописал реальный адрес справа
        r = client.get("/login", headers={"X-Forwarded-For": "10.254.100.5, 8.8.8.8"})
        assert r.status_code == 403
        # и наоборот: подделал чужой, реальный разрешён
        r = client.get("/login", headers={"X-Forwarded-For": "8.8.8.8, 10.254.100.5"})
        assert r.status_code == 200

    def test_without_header_uses_socket_peer(self, client, allowlist):
        allowlist("10.254.100.0/24")
        # у TestClient адрес клиента — "testclient", это не IP → запрет
        assert client.get("/login").status_code == 403

    def test_public_paths_stay_open(self, client, allowlist):
        allowlist("10.254.100.0/24")
        h = {"X-Forwarded-For": "8.8.8.8"}
        assert client.get("/api/v1/health", headers=h).status_code == 200
        assert client.get("/api/v1/version", headers=h).status_code == 200
        assert client.get("/install", headers=h).status_code == 200
        assert client.get("/static/app.css", headers=h).status_code == 200
        # файла нет — 404, а не 403: скачивание не блокируется списком
        assert client.get("/download/missing.exe", headers=h).status_code == 404
        # страница со списком файлов — админская
        assert client.get("/download", headers=h).status_code == 403

    def test_parse_nets_skips_garbage(self):
        nets = main_module._parse_nets("10.0.0.0/8, , not-a-net, 192.168.1.5")
        assert [str(n) for n in nets] == ["10.0.0.0/8", "192.168.1.5/32"]
