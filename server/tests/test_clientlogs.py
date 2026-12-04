"""Тесты диагностики клиентов: версия клиента и приём журналов на сервер."""
from pathlib import Path

import pytest

from cslvpn.config import settings
from cslvpn.models import Network
from sqlalchemy import select

MASTER = "CSL-OFFICE-2026"
V1, V2 = "9.9.1", "9.9.2"


def _token_for(client, db) -> tuple[str, int]:
    """Регистрирует устройство в первой сети и возвращает (agent_token, member_id)."""
    from cslvpn.service import create_network

    # своя сеть: у чужих сетей может быть другой мастер-пароль или обязательный токен
    net = db.scalar(select(Network).where(Network.name == "Журналы"))
    if net is None:
        net = create_network(db, name="Журналы", cidr="10.233.0.0/24",
                             master_password=MASTER, admin="test")
    r = client.post("/api/v1/enroll", json={
        "network_slug": net.slug, "hostname": "logs-test", "device_os": "windows",
        "device_arch": "x64", "device_id": "logs-test-1", "protocol": "wireguard",
        "master_password": MASTER,
    })
    assert r.status_code == 200, r.text
    return r.json()["agent_token"], r.json()["member_id"]


@pytest.fixture()
def downloads(tmp_path):
    """Подменяет каталог выгрузки пустым временным."""
    original = settings.downloads_dir
    object.__setattr__(settings, "downloads_dir", tmp_path)
    try:
        yield tmp_path
    finally:
        object.__setattr__(settings, "downloads_dir", original)


@pytest.fixture()
def logs_dir():
    """Чистит каталог журналов устройств после теста."""
    root = Path(settings.data_dir) / "client-logs"
    yield root
    import shutil

    shutil.rmtree(root, ignore_errors=True)


class TestClientVersion:
    def test_fallback_to_settings(self, client, downloads):
        r = client.get("/api/v1/client-version")
        assert r.status_code == 200
        data = r.json()
        assert data["version"] == settings.client_version
        assert data["downloads"] == {}

    def test_version_from_artifacts(self, client, downloads):
        (downloads / f"CSL-VPN-Setup-{V1}.exe").write_bytes(b"x")
        (downloads / f"CSL-VPN-Setup-{V2}.exe").write_bytes(b"x")
        (downloads / f"cslvpn-client_{V2}_amd64.deb").write_bytes(b"x")
        r = client.get("/api/v1/client-version")
        data = r.json()
        assert data["version"] == V2
        assert data["downloads"]["windows-setup"]["url"] == "/download/latest/windows-setup"
        assert data["downloads"]["linux-deb"]["version"] == V2
        assert "windows-msi" not in data["downloads"]  # не выложен — не показываем


class TestLogUpload:
    def test_unauthorized(self, client):
        r = client.post("/api/v1/logs", content=b"log text")
        assert r.status_code == 401

    def test_upload_and_store(self, client, db, logs_dir):
        token, member_id = _token_for(client, db)
        r = client.post("/api/v1/logs?reason=manual", content="2026-12-04 INFO тест".encode(),
                        headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200 and r.json()["ok"] is True
        directory = logs_dir / str(member_id)
        files = list(directory.glob("*.log"))
        assert len(files) == 1
        content = files[0].read_text(encoding="utf-8")
        assert "member=" + str(member_id) in content.splitlines()[0]
        assert "INFO тест" in content
        assert files[0].name.endswith("_manual.log")

    def test_reason_sanitized(self, client, db, logs_dir):
        token, member_id = _token_for(client, db)
        r = client.post("/api/v1/logs?reason=../../evil", content=b"x",
                        headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        name = r.json()["file"]
        assert "/" not in name and ".." not in name
        assert name.endswith("_evil.log")  # только опасные символы вырезаны

    def test_empty_rejected(self, client, db, logs_dir):
        token, _ = _token_for(client, db)
        r = client.post("/api/v1/logs", content=b"",
                        headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 422

    def test_too_big_rejected(self, client, db, logs_dir):
        token, _ = _token_for(client, db)
        r = client.post("/api/v1/logs", content=b"x" * (1024 * 1024 + 1),
                        headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 413

    def test_rotation_keeps_ten(self, client, db, logs_dir):
        token, member_id = _token_for(client, db)
        for i in range(12):
            r = client.post(f"/api/v1/logs?reason=r{i}", content=f"запись {i}".encode(),
                            headers={"Authorization": f"Bearer {token}"})
            assert r.status_code == 200
        files = list((logs_dir / str(member_id)).glob("*.log"))
        assert len(files) == 10


class TestAdminLogView:
    def test_member_page_lists_logs(self, client, admin_client, db, logs_dir):
        token, member_id = _token_for(client, db)
        client.post("/api/v1/logs?reason=error", content="ERROR упало".encode(),
                    headers={"Authorization": f"Bearer {token}"})
        r = admin_client.get(f"/members/{member_id}")
        assert r.status_code == 200
        assert "Журналы устройства" in r.text and "авто: ошибка подключения" in r.text

    def test_view_and_download(self, client, admin_client, db, logs_dir):
        token, member_id = _token_for(client, db)
        client.post("/api/v1/logs", content="строка <тег> журнала".encode(),
                    headers={"Authorization": f"Bearer {token}"})
        name = next((logs_dir / str(member_id)).glob("*.log")).name
        r = admin_client.get(f"/members/{member_id}/logs/{name}")
        assert r.status_code == 200
        assert "&lt;тег&gt;" in r.text  # HTML экранируется
        r = admin_client.get(f"/members/{member_id}/logs/{name}?download=1")
        assert "attachment" in r.headers["content-disposition"]
        assert "строка <тег> журнала" in r.text

    def test_traversal_blocked(self, admin_client, db, logs_dir):
        from cslvpn.models import Member

        m = db.scalar(select(Member).limit(1))
        assert m is not None
        r = admin_client.get(f"/members/{m.id}/logs/..%2F..%2Fserver.env")
        assert r.status_code in (404, 422)

    def test_anonymous_redirected(self, client, db, logs_dir):
        from cslvpn.models import Member

        m = db.scalar(select(Member).limit(1))
        r = client.get(f"/members/{m.id}/logs/whatever.log", follow_redirects=False)
        assert r.status_code == 303  # на страницу входа
