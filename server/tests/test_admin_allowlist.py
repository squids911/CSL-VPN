"""Белый список подсетей для доступа к панели управления."""
import ipaddress

import pytest

from cslvpn import main as main_module


@pytest.fixture()
def allowlist(monkeypatch):
    """TestClient is a trusted synthetic proxy unless a test overrides it."""
    monkeypatch.setattr(main_module, '_trusted_proxy', lambda peer: peer == 'testclient')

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

    def test_invalid_network_fails_closed(self):
        with pytest.raises(ValueError):
            main_module._parse_nets("not-a-net")
        with pytest.raises(ValueError):
            main_module._parse_nets(", ,")
        with pytest.raises(ValueError):
            main_module._parse_nets("10.0.0.0/8,not-a-net")
        assert [str(n) for n in main_module._parse_nets("10.0.0.0/8, , 192.168.1.5")] == ["10.0.0.0/8", "192.168.1.5/32"]

    def test_direct_spoofed_headers_do_not_bypass(self, client, allowlist, monkeypatch):
        allowlist('10.254.100.0/24')
        monkeypatch.setattr(main_module, '_trusted_proxy', lambda peer: False)
        assert client.get('/login', headers={'X-Forwarded-For': '10.254.100.5', 'X-Forwarded-Proto': 'https'}).status_code == 403

    def test_trusted_proxy_cannot_fallback_to_own_address(self, client, allowlist):
        allowlist('10.254.100.0/24')
        assert client.get('/login').status_code == 403
        assert client.get('/login', headers={'X-Forwarded-For': '10.254.100.5,'}).status_code == 403
        assert client.get('/login', headers=[('X-Forwarded-For', '10.254.100.5'), ('X-Forwarded-For', '8.8.8.8')]).status_code == 403

    def test_proxy_header_middleware_scheme_and_peer(self, monkeypatch):
        import asyncio
        observed = []
        async def app(scope, receive, send):
            observed.append(scope)
        middleware = main_module.TrustedProxyHeadersMiddleware(app)
        monkeypatch.setattr(main_module, 'TRUSTED_PROXY_NETS', [ipaddress.ip_network('192.0.2.10/32')])
        async def check(peer, headers):
            scope = {'type': 'http', 'client': (peer, 1234), 'scheme': 'http', 'headers': headers}
            await middleware(scope, None, None)
            return observed[-1]
        direct = asyncio.run(check('192.0.2.11', [(b'x-forwarded-for', b'10.1.2.3'), (b'x-forwarded-proto', b'https')]))
        assert direct['client'][0] == '192.0.2.11' and direct['scheme'] == 'http'
        proxied = asyncio.run(check('192.0.2.10', [(b'x-forwarded-for', b'1.2.3.4, 10.1.2.3'), (b'x-forwarded-proto', b'https')]))
        assert proxied['client'][0] == '10.1.2.3' and proxied['scheme'] == 'https'
        missing = asyncio.run(check('192.0.2.10', []))
        assert missing['client'] is None


def test_real_peer_allowlist_with_proxy_and_direct_requests(monkeypatch):
    """Exercise the entire ASGI middleware stack using IP socket peers."""
    from starlette.testclient import TestClient
    monkeypatch.setattr(main_module, 'ADMIN_ALLOWED_NETS', [ipaddress.ip_network('10.254.100.0/24')])
    monkeypatch.setattr(main_module, 'TRUSTED_PROXY_NETS', [ipaddress.ip_network('192.0.2.10/32')])
    with TestClient(main_module.app, client=('192.0.2.11', 1234)) as direct:
        assert direct.get('/login', headers={'X-Forwarded-For': '10.254.100.5'}).status_code == 403
    with TestClient(main_module.app, client=('192.0.2.10', 1234)) as proxy:
        assert proxy.get('/login', headers={'X-Forwarded-For': '8.8.8.8, 10.254.100.5'}).status_code == 200
        assert proxy.get('/login', headers={'X-Forwarded-For': '10.254.100.5, 8.8.8.8'}).status_code == 403
        assert proxy.get('/login').status_code == 403
    with TestClient(main_module.app, client=('10.254.100.5', 1234)) as allowed_direct:
        assert allowed_direct.get('/login', headers={'X-Forwarded-For': '8.8.8.8'}).status_code == 200
