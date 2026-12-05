"""Тесты клиентского ядра: работают против живого тестового сервера CSL-VPN.

Туннель всегда в dry-run (CSLVPN_DRY_RUN=1): команды ОС не выполняются, но
профили, имена интерфейсов, heartbeat и список участников — настоящие.
"""
import os
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

MASTER_PW = os.getenv("CSLVPN_TEST_PASSWORD", "CSL-OFFICE-2026")
MASTER_PW_2 = os.getenv("CSLVPN_TEST_PASSWORD_2", "CSL-DEV-2026")
os.environ.setdefault("CSLVPN_DRY_RUN", "1")


@pytest.fixture(scope="session")
def server_url():
    """Адрес живого сервера из переменной окружения (по умолчанию локальный стенд)."""
    return os.getenv("CSLVPN_TEST_SERVER", "http://127.0.0.1:8000")


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CSLVPN_CLIENT_DATA", str(tmp_path / "data"))
    return tmp_path / "data"


@pytest.fixture()
def api(server_url):
    from cslvpn_client.api import ServerApi

    return ServerApi(server_url)


@pytest.fixture()
def core(server_url, data_dir):
    from cslvpn_client.core import ClientCore
    from cslvpn_client.settings import ClientState

    state = ClientState(server=server_url)
    c = ClientCore(state=state, heartbeat_interval=3600)
    yield c
    c.shutdown()


def _open_networks(core):
    """Открытые сети сервера, в которых есть WireGuard (для простых проверок)."""
    return [n for n in core.load_networks() if "wireguard" in n["protocols"]]


def _enroll(core, network, protocol="wireguard", password=MASTER_PW):
    try:
        return core.enroll(network["slug"], protocol, master_password=password)
    except Exception as exc:  # noqa: BLE001 — пароль второй сети может отличаться
        pytest.skip(f"не удалось зарегистрироваться в сети {network['slug']}: {exc}")


class TestApi:
    def test_health(self, api):
        assert api.health()["status"] == "ok"

    def test_networks(self, api):
        nets = api.networks()
        assert isinstance(nets, list)
        if nets:
            assert {"slug", "name", "cidr", "protocols"} <= set(nets[0])

    def test_unknown_host_error_is_friendly(self):
        from cslvpn_client.api import ApiError, ServerApi

        with pytest.raises(ApiError):
            ServerApi("http://127.0.0.1:9", timeout=1).health()


class TestState:
    def test_roundtrip_multi_network(self, tmp_path):
        from cslvpn_client.settings import ClientState, NetworkProfile

        path = tmp_path / "client.json"
        st = ClientState()
        st.networks["ofis"] = NetworkProfile(slug="ofis", name="Офис", member_id=7,
                                             agent_token="t1", vpn_ip="10.0.0.2")
        st.networks["dev"] = NetworkProfile(slug="dev", name="Разработка", member_id=8,
                                            agent_token="t2", vpn_ip="10.0.1.2",
                                            protocol="softether-sstp")
        st.debug_mode = True
        st.save(path)
        loaded = ClientState.load(path)
        assert list(loaded.networks) == ["ofis", "dev"]
        assert loaded.networks["ofis"].vpn_ip == "10.0.0.2"
        assert loaded.networks["dev"].protocol == "softether-sstp"
        assert loaded.enrolled and loaded.debug_mode is True

    def test_legacy_single_network_migrates(self):
        """Старый client.json (одна сеть на устройство) читается без потерь."""
        from cslvpn_client.settings import ClientState

        legacy = {
            "server": "https://v.csl.by", "member_id": 3, "agent_token": "tok",
            "network_slug": "test", "network_name": "Test", "vpn_ip": "10.93.0.2",
            "protocol": "wireguard", "network_cidr": "10.93.0.0/24",
            "configs": {"wireguard": {"config": "[Interface]"}},
        }
        st = ClientState.from_dict(legacy)
        assert list(st.networks) == ["test"]
        profile = st.networks["test"]
        assert profile.member_id == 3 and profile.agent_token == "tok"
        assert profile.vpn_ip == "10.93.0.2" and profile.network_cidr == "10.93.0.0/24"
        assert st.enrolled

    def test_missing_file_gives_defaults(self, tmp_path):
        from cslvpn_client.settings import ClientState

        assert ClientState.load(tmp_path / "none.json").enrolled is False

    def test_device_id_is_stable(self):
        from cslvpn_client.settings import device_id

        assert device_id() == device_id()
        assert len(device_id()) == 36

    def test_file_permissions_0600(self, tmp_path):
        from cslvpn_client.settings import ClientState

        p = ClientState().save(tmp_path / "c.json")
        assert oct(p.stat().st_mode)[-3:] == "600"

    def test_password_not_saved_to_disk(self, tmp_path):
        from cslvpn_client.settings import ClientState

        st = ClientState(master_password="SUPER-SECRET")
        path = st.save(tmp_path / "c.json")
        assert "SUPER-SECRET" not in path.read_text()


class TestLogs:
    def test_secrets_redacted(self):
        from cslvpn_client.logs import ClientLog

        log = ClientLog()
        log.add_secret("agent-token-123")
        record = log.info("core", "запрос с токеном agent-token-123")
        assert "agent-token-123" not in record.message
        assert "***" in record.message

    def test_file_written_only_in_debug(self, tmp_path):
        from cslvpn_client.logs import ClientLog

        log = ClientLog()
        log.info("core", "до включения")
        assert log.file_path is None
        log.set_debug(True, tmp_path)
        log.info("core", "после включения")
        assert log.file_path is not None and log.file_path.exists()
        assert "после включения" in log.file_path.read_text(encoding="utf-8")
        log.set_debug(False)
        assert log.file_path is None


class TestCore:
    def test_load_networks(self, core):
        nets = core.load_networks()
        assert isinstance(nets, list) and nets

    def test_networks_report_password_requirement(self, core):
        nets = core.load_networks()
        assert all("requires_password" in n for n in nets)

    def test_enroll_without_password_rejected(self, core):
        from cslvpn_client.api import ApiError

        target = core.load_networks()[0]
        with pytest.raises(ApiError) as exc:
            core.enroll(target["slug"], "wireguard")
        assert exc.value.status == 403

    def test_enroll_and_connect(self, core):
        nets = _open_networks(core)
        res = _enroll(core, nets[0])
        assert res["vpn_ip"]
        assert core.state.enrolled
        slug = res["network"]["slug"]
        status = core.connect(slug)
        assert status.state == "connected", status.text
        assert core.state.networks[slug].protocol == "wireguard"
        core.send_heartbeat(slug)
        me = core.api.me(core.state.networks[slug].agent_token)
        assert me["status"] == "online"
        assert me["speedtest_url"].startswith("http://")
        core.disconnect(slug)
        assert core.is_connected(slug) is False

    def test_connect_without_enrollment(self, server_url, data_dir):
        from cslvpn_client.core import ClientCore
        from cslvpn_client.settings import ClientState

        c = ClientCore(state=ClientState(server=server_url))
        assert c.connect().state == "error"

    def test_two_networks_at_once(self, core):
        """Клиент держит два туннеля одновременно: независимые имена и отключение."""
        nets = _open_networks(core)
        if len(nets) < 2:
            pytest.skip("на сервере меньше двух открытых сетей")
        first = _enroll(core, nets[0], password=MASTER_PW)
        second = _enroll(core, nets[1], password=MASTER_PW_2)
        slug1, slug2 = first["network"]["slug"], second["network"]["slug"]
        assert slug1 != slug2
        assert core.connect(slug1).state == "connected"
        assert core.connect(slug2).state == "connected"
        assert sorted(core.connected_slugs()) == sorted([slug1, slug2])

        from cslvpn_client.settings import data_dir as client_data_dir
        from cslvpn_client.tunnel import tunnel_key

        names = {p.stem for p in (client_data_dir() / "wireguard").glob("*.conf")}
        assert f"cslvpn-{tunnel_key(slug1)}" in names
        assert f"cslvpn-{tunnel_key(slug2)}" in names

        core.disconnect(slug1)
        assert core.is_connected(slug1) is False
        assert core.is_connected(slug2) is True

    def test_protocol_switch_softether(self, core):
        nets = [n for n in core.load_networks() if "softether-sstp" in n["protocols"]]
        if not nets:
            pytest.skip("сеть без SSTP")
        res = _enroll(core, nets[0], "softether-sstp")
        slug = res["network"]["slug"]
        st = core.connect(slug)
        assert st.state == "connected", st.text
        core.disconnect(slug)

    def test_peers_list(self, core):
        nets = _open_networks(core)
        res = _enroll(core, nets[0])
        slug = res["network"]["slug"]
        core.connect(slug)
        core.send_heartbeat(slug)
        data = core.fetch_peers(slug)
        assert data is not None
        assert data["network"]["slug"] == slug
        me = next(p for p in data["peers"] if p["is_self"])
        assert me["online"] is True
        assert me["vpn_ip"] == res["vpn_ip"]
        assert data["online_window_seconds"] > 0

    def test_remove_network(self, core):
        nets = _open_networks(core)
        res = _enroll(core, nets[0])
        slug = res["network"]["slug"]
        core.connect(slug)
        core.remove_network(slug)
        assert slug not in core.state.networks
        assert core.state.enrolled is False

    def test_events_are_emitted(self, core):
        seen: list[tuple[str, str]] = []
        core.events.on_status = lambda slug, st: seen.append((slug, st.state))
        nets = _open_networks(core)
        res = _enroll(core, nets[0])
        slug = res["network"]["slug"]
        core.connect(slug)
        core.disconnect(slug)
        assert (slug, "connected") in seen
        assert (slug, "idle") in seen


class TestSpeedtest:
    def test_server_endpoints(self, api):
        """Тест скорости до сервера: скачивание, отдача и задержка."""
        nets = api.networks()
        res = api.enroll(network_slug=nets[0]["slug"], hostname="speedtest",
                         device_os="windows", device_arch="x64", device_id="speedtest-1",
                         protocol="wireguard", master_password=MASTER_PW)
        token = res["agent_token"]
        received, seconds = api.speedtest_download(token, 512 * 1024)
        assert received == 512 * 1024 and seconds > 0
        sent, seconds = api.speedtest_upload(token, 256 * 1024)
        assert sent == 256 * 1024 and seconds > 0
        samples = api.latency(2)
        assert len(samples) == 2 and all(s > 0 for s in samples)

    def test_peer_protocol(self, monkeypatch):
        """Слушатель участника и клиент теста скорости: ping, приём, отдача."""
        from cslvpn_client import speedtest as st

        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        with socket.socket() as probe_socket:
            probe_socket.bind(("127.0.0.1", 0))
            port = probe_socket.getsockname()[1]
        listener = st.PeerListener("test", "127.0.0.1", "127.0.0.0/8", port=port, firewall=False)
        assert listener.start(wait=2) is True
        try:
            result = st.peer_test("127.0.0.1", port=port, size=256 * 1024)
            assert result.ok, result.error
            assert result.ping_ms is not None and result.ping_ms >= 0
            assert result.download_mbps and result.download_mbps > 0
            assert result.upload_mbps and result.upload_mbps > 0
            assert result.bytes_down >= 256 * 1024 and result.bytes_up == 256 * 1024
            check = st.probe("127.0.0.1", port=port)
            assert check["online"] is True and check["method"] == "tcp"
        finally:
            listener.stop()
        assert listener.running is False

    def test_peer_line_reader_keeps_coalesced_data(self):
        from cslvpn_client import speedtest as st

        reader, sender = socket.socketpair()
        try:
            reader.settimeout(1)
            sender.sendall(b"DATA 8\nabcdefgh")
            assert st._recv_line(reader) == "DATA 8"
            assert st._recv_exact(reader, 8) == 8
        finally:
            reader.close()
            sender.close()

    def test_peer_handler_keeps_pipelined_commands(self):
        from cslvpn_client import speedtest as st

        reader, sender = socket.socketpair()
        try:
            reader.settimeout(1)
            sender.sendall(b"CSLST/1 PING\nCSLST/1 PING\n")
            handler = object.__new__(st._Handler)
            handler.request = reader
            assert handler._readline() == "CSLST/1 PING"
            assert handler._readline() == "CSLST/1 PING"
        finally:
            reader.close()
            sender.close()

    def test_peer_unreachable(self, monkeypatch):
        from cslvpn_client import speedtest as st

        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        with socket.socket() as probe_socket:
            probe_socket.bind(("127.0.0.1", 0))
            port = probe_socket.getsockname()[1]
        result = st.peer_test("127.0.0.1", port=port, size=1024, timeout=1)
        assert not result.ok and "не отвечает" in result.error

    def test_dry_run_skips_listener(self):
        from cslvpn_client import speedtest as st

        listener = st.PeerListener("test", "127.0.0.1", "127.0.0.0/8", port=1, firewall=False)
        assert listener.start() is False


class TestTunnel:
    def test_names_are_unique_per_network(self):
        from cslvpn_client.tunnel import make_tunnel, tunnel_key

        a = make_tunnel("wireguard", "ofis")
        b = make_tunnel("wireguard", "razrabotka")
        assert a.iface != b.iface
        assert a.iface.startswith("cslvpn-") and len(a.iface) <= 32
        assert tunnel_key("ofis") != tunnel_key("Офис")
        assert make_tunnel("l2tp-ipsec", "ofis").conn != make_tunnel("l2tp-ipsec", "dev").conn
        assert make_tunnel("softether-sstp", "ofis").account != \
            make_tunnel("softether-sstp", "dev").account

    def test_wireguard_config_written(self, data_dir):
        from cslvpn_client.tunnel import WireGuardTunnel

        t = WireGuardTunnel("test0")
        path = t.write_config("[Interface]\nPrivateKey = x\n")
        assert path.exists() and "PrivateKey" in path.read_text()
        assert t.up("[Interface]\nPrivateKey = x\n").ok  # dry-run
        assert t.down().ok

    def test_softether_params_parsing(self):
        from cslvpn_client.core import _softether_params

        p = _softether_params("# x\n[SSTP]\nServer=v.csl.by:443\nUsername=u1\nPassword=p1\nHub=CSL_X\n")
        assert p["host"] == "v.csl.by" and p["port"] == 443
        assert p["username"] == "u1" and p["hub"] == "CSL_X"

    def test_l2tp_profile_parsing(self):
        """Профиль нативного L2TP от сервера разбирается в поля для RAS."""
        from cslvpn_client.core import _softether_params

        text = (
            "# CSL-VPN · L2TP/IPsec · сеть «Офис»\n[L2TP]\nServer=v.csl.by\n"
            "Username=u123\nPassword=p@ss\nPreSharedKey=PSK-XYZ\nAuthType=MSCHAPv2\n"
        )
        p = _softether_params(text)
        assert p["host"] == "v.csl.by"
        assert p["username"] == "u123"
        assert p["password"] == "p@ss"
        assert p["psk"] == "PSK-XYZ"      # ключ приводится к общему имени

    def test_wireguard_profile_parsing(self):
        from cslvpn_client.core import _softether_params

        text = "[Interface]\nAddress = 10.255.0.5/32\n\n[Peer]\nEndpoint = v.csl.by:51821\n"
        # адрес сервера из WG-профиля не вытаскиваем: шлюз берётся из Endpoint-профиля
        assert _softether_params(text).get("host", "") == ""

    def test_softether_account_configure_dry_run(self):
        from cslvpn_client.tunnel import SoftEtherTunnel

        t = SoftEtherTunnel("ofis")
        res = t.configure(host="v.csl.by", port=443, hub="CSL_X", username="u", password="p")
        assert res.ok

    def test_l2tp_dry_run(self):
        from cslvpn_client.tunnel import L2TPTunnel

        t = L2TPTunnel("ofis")
        assert t.configure(host="v.csl.by", username="u", password="p", psk="k").ok

    def test_factory(self):
        from cslvpn_client.tunnel import L2TPTunnel, SoftEtherTunnel, WireGuardTunnel, make_tunnel

        assert isinstance(make_tunnel("wireguard"), WireGuardTunnel)
        assert isinstance(make_tunnel("softether-sstp"), SoftEtherTunnel)
        assert isinstance(make_tunnel("softether-l2tp"), L2TPTunnel)
        with pytest.raises(ValueError):
            make_tunnel("ipsec-ikev1")

    def test_every_protocol_has_tunnel(self):
        """Все 6 протоколов должны иметь реализацию (раньше l2tp-ipsec падал)."""
        from cslvpn_client.settings import PROTOCOLS
        from cslvpn_client.tunnel import make_tunnel

        for key, _label in PROTOCOLS:
            assert make_tunnel(key, "net") is not None, key

    def test_secrets_redacted_from_command_detail(self):
        """Пароль/PSK не должны попадать в текст ошибки (он уходит в GUI и логи)."""
        from cslvpn_client import tunnel as tn

        t = tn.make_tunnel("l2tp-ipsec")
        res = t.configure(host="v.csl.by", username="u1", password="SECRET-PW", psk="SECRET-PSK")
        assert "SECRET-PW" not in res.detail and "SECRET-PSK" not in res.detail


class TestRoutes:
    def test_routes_never_default_route(self, core):
        """Маршруты — только подсеть сети: никакого 0.0.0.0/0 («шлюз не нужен»)."""
        from cslvpn_client.settings import NetworkProfile

        core.state.networks["x"] = NetworkProfile(slug="x", network_cidr="10.255.7.0/24",
                                                  extra_routes="10.255.8.0/24, 0.0.0.0/0")
        routes = core.routes_for_network("x")
        assert "10.255.7.0/24" in routes
        assert "10.255.8.0/24" in routes
        assert "0.0.0.0/0" not in routes

    def test_routes_fallback(self, core):
        assert core.routes_for_network("нет-такой") == ("10.255.0.0/16",)

    def test_preflight_silent_in_dry_run(self, core):
        from cslvpn_client.settings import NetworkProfile

        core.state.networks["x"] = NetworkProfile(slug="x", protocol="wireguard")
        assert core.preflight("x") == []


class TestHiddenSubprocess:
    """Регрессия: дочерние консольные утилиты на Windows не должны показывать окно."""

    def test_no_flags_on_posix(self, monkeypatch):
        import os

        from cslvpn_client.tunnel import hidden_subprocess_kwargs

        monkeypatch.setattr(os, "name", "posix")
        assert hidden_subprocess_kwargs() == {}

    def test_create_no_window_on_windows(self, monkeypatch):
        import os

        from cslvpn_client.tunnel import hidden_subprocess_kwargs

        monkeypatch.setattr(os, "name", "nt")
        kwargs = hidden_subprocess_kwargs()
        assert kwargs.get("creationflags") == 0x08000000  # CREATE_NO_WINDOW

    def test_run_passes_hidden_kwargs(self, monkeypatch):
        """_run обязан передавать CREATE_NO_WINDOW в subprocess.run."""
        import os
        from types import SimpleNamespace

        from cslvpn_client import tunnel as tn

        monkeypatch.setattr(os, "name", "nt")
        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(returncode=0, stdout="ok", stderr="")

        monkeypatch.setattr(tn.subprocess, "run", fake_run)
        result = tn._run(["echo", "hi"])
        assert result.ok
        assert captured.get("creationflags") == 0x08000000

    def test_ping_passes_hidden_kwargs(self, monkeypatch):
        """ping (периодический опрос участников) — самый частый источник мелькания."""
        import os
        from types import SimpleNamespace

        from cslvpn_client import speedtest as st

        monkeypatch.setattr(os, "name", "nt")
        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(returncode=0, stdout="время=12мс", stderr="")

        monkeypatch.setattr(st.subprocess, "run", fake_run)
        assert st.icmp_ping("10.0.0.1") == 12.0
        assert captured.get("creationflags") == 0x08000000


class TestWindowsDeps:
    """Проверки окружения Windows-клиента — без сервера и без Windows."""

    def test_softether_vpncmd_env_override(self, tmp_path, monkeypatch):
        from cslvpn_client.tunnel import softether_vpncmd

        fake = tmp_path / "vpncmd.exe"
        fake.write_text("", encoding="utf-8")
        monkeypatch.setenv("CSLVPN_VPNCMD", str(fake))
        assert softether_vpncmd() == str(fake)

        monkeypatch.setenv("CSLVPN_VPNCMD", str(tmp_path / "нет-такого.exe"))
        # несуществующий override игнорируется, дальше — поиск по стандартным путям
        assert softether_vpncmd() != str(tmp_path / "нет-такого.exe")

    def test_softether_installer_url_is_official(self):
        from cslvpn_client.tunnel import SOFTETHER_WINDOWS_URL

        assert SOFTETHER_WINDOWS_URL.startswith(
            "https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/releases/download/"
        )
        assert SOFTETHER_WINDOWS_URL.endswith(".exe")

    def test_deps_json_matches_client_url(self):
        import json

        from cslvpn_client.tunnel import SOFTETHER_WINDOWS_URL

        deps = json.loads(
            (Path(__file__).resolve().parents[2] / "packaging/windows/deps.json").read_text(
                encoding="utf-8"
            )
        )
        se = deps["dependencies"]["SoftEther VPN Client"]
        assert se["url"] == SOFTETHER_WINDOWS_URL, "ссылка в deps.json и в клиенте разошлась"
        assert se["file"].endswith(".exe")
        assert se["kind"] == "exe"


class TestCli:
    def test_networks_output(self, capsys, server_url, data_dir):
        from cslvpn_client.cli import main

        code = main(["--server", server_url, "networks"])
        out = capsys.readouterr().out
        assert code == 0 and "/24" in out

    def test_status_requires_enrollment(self, server_url, data_dir):
        from cslvpn_client.cli import main

        assert main(["--server", server_url, "status"]) == 1

    def test_enroll_status_peers(self, capsys, server_url, data_dir):
        from cslvpn_client.cli import main
        from cslvpn_client.settings import ClientState

        state = ClientState.load()
        assert state.enrolled is False
        nets = main(["--server", server_url, "--json", "networks"])
        assert nets == 0
        import json

        first = json.loads(capsys.readouterr().out)[0]
        code = main(["--server", server_url, "enroll", "--network", first["slug"],
                     "--protocol", "wireguard", "--password", MASTER_PW])
        assert code == 0
        capsys.readouterr()
        assert main(["--server", server_url, "status"]) == 0
        out = capsys.readouterr().out
        assert first["name"] in out and "WireGuard" in out
        assert main(["--server", server_url, "peers", "--network", first["slug"]]) == 0
        capsys.readouterr()
        assert main(["--server", server_url, "connect", "--network", first["slug"]]) == 0
        capsys.readouterr()
        assert main(["--server", server_url, "disconnect", "--all"]) == 0

    def test_help(self):
        from cslvpn_client.cli import build_parser

        assert build_parser().prog == "cslvpn"


class TestAndroidExport:
    def test_export_android_files(self, core, tmp_path):
        nets = _open_networks(core)
        core.state.platform = "android"
        res = _enroll(core, nets[0])
        written = core.export_android(str(tmp_path), slug=res["network"]["slug"])
        assert set(written) == {"wireguard", "l2tp-ipsec", "json"}
        conf = Path(written["wireguard"]).read_text()
        assert "[Interface]" in conf and "PrivateKey" in conf
        l2tp = Path(written["l2tp-ipsec"]).read_text()
        assert "IPsec PSK" in l2tp and "Сервер:" in l2tp

    def test_provisioning_contains_six_protocols(self, core):
        nets = _open_networks(core)
        res = _enroll(core, nets[0])
        data = core.android_provisioning(res["network"]["slug"])
        assert len(data["protocols"]) >= 4
        assert data["recommended"] == "wireguard"
        assert data["wireguard_qr_svg"].startswith("<svg")


class TestProtocolList:
    def test_all_six_protocols_defined(self):
        from cslvpn_client.settings import PROTOCOLS

        keys = {k for k, _ in PROTOCOLS}
        assert keys == {"wireguard", "softether-sstp", "softether-l2tp",
                        "l2tp-ipsec", "softether-openvpn", "softether-udp"}

    def test_protocol_info_has_real_ports(self, api):
        """Сервер обязан отдавать порты этой сети (SSTP 4443, WG 518xx), а не константы."""
        nets = api.networks()
        if not nets:
            return
        res = api.enroll(network_slug=nets[0]["slug"], hostname="ports-test",
                         device_os="windows", device_arch="x64",
                         device_id="ports-test-1", protocol="wireguard",
                         master_password=MASTER_PW)
        info = res["protocol_info"]
        assert info["wireguard"]["port"] >= 51820
        if "softether-sstp" in info:
            assert info["softether-sstp"]["port"] != 443  # 443 занят NPM
        assert info["wireguard"]["network_cidr"] == nets[0]["cidr"]


class TestLogLevels:
    def test_five_levels_ordered(self):
        from cslvpn_client.logs import LEVELS, LEVEL_NAMES

        assert list(LEVEL_NAMES) == ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"]
        assert [LEVELS[name] for name in LEVEL_NAMES] == sorted(LEVELS.values())

    def test_min_level_filters_file(self, tmp_path):
        from cslvpn_client.logs import ClientLog

        log = ClientLog()
        log.set_debug(True, tmp_path)
        log.set_level("WARN")
        log.trace("t", "трассировка")
        log.debug_("t", "отладка")
        log.warn("t", "внимание")
        log.error("t", "ошибка")
        text = log.file_path.read_text(encoding="utf-8")
        assert "трассировка" not in text and "отладка" not in text
        assert "внимание" in text and "ошибка" in text
        log.set_level("TRACE")
        log.trace("t", "теперь видно")
        assert "теперь видно" in log.file_path.read_text(encoding="utf-8")
        log.set_debug(False)

    def test_as_text_respects_level(self):
        from cslvpn_client.logs import ClientLog

        log = ClientLog()
        log.trace("t", "мелочь")
        log.error("t", "важное")
        log.set_level("ERROR")
        text = log.as_text()
        assert "важное" in text and "мелочь" not in text
        assert "мелочь" in log.as_text(respect_level=False)


class TestUpdater:
    def test_parse_version(self):
        from cslvpn_client.updater import parse_version

        assert parse_version("0.3.0") == (0, 3, 0)
        assert parse_version("v1.2.3.4-beta") == (1, 2, 3, 4)
        assert parse_version("") == ()

    def test_is_newer(self):
        from cslvpn_client.updater import is_newer

        assert is_newer("0.3.0", "0.2.1")
        assert not is_newer("0.2.1", "0.3.0")
        assert not is_newer("0.3.0", "0.3.0")
        assert is_newer("0.3.1", "0.3")
        assert not is_newer("", "0.3.0")

    def test_check_against_stand(self, api):
        """Стенд без выложенных сборок → сервер отвечает версией из настроек."""
        from cslvpn_client.updater import check

        info = check(api, current="0.3.0")
        assert info.error == ""
        assert info.version  # какая-то версия есть всегда
        assert info.available is False  # 0.1.0 (настройки сервера) не новее 0.3.0


class TestDiagnostics:
    def test_upload_requires_enrollment(self, core):
        import pytest as _pytest

        from cslvpn_client.api import ApiError

        with _pytest.raises(ApiError):
            core.upload_logs()

    def test_upload_to_stand(self, core):
        nets = _open_networks(core)
        res = _enroll(core, nets[0])
        core.log.info("test", "диагностическая запись")
        result = core.upload_logs(reason="manual")
        assert result["ok"] is True and result["stored_bytes"] > 0
        assert result["file"].endswith("_manual.log")
        del res

    def test_auto_upload_only_in_debug(self, core):
        nets = _open_networks(core)
        _enroll(core, nets[0])
        slug = nets[0]["slug"]
        core.state.debug_mode = False
        core._auto_upload_log(slug)
        assert slug not in core._log_sent_at  # не отправляли
        core.state.debug_mode = True
        core._auto_upload_log(slug)
        assert slug in core._log_sent_at      # поставлено в очередь
        sent = list(core._log_sent_at)
        core._auto_upload_log(slug)           # повтор — кулдаун
        assert core._log_sent_at[slug] == core._log_sent_at[sent[0]]


class TestWindowsPolling:
    def test_no_periodic_console_for_wireguard_and_ras(self, tmp_path, monkeypatch):
        from cslvpn_client import tunnel as tn

        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        monkeypatch.setattr(tn, "is_windows", lambda: True)
        monkeypatch.setattr(tn, "data_dir", lambda: tmp_path)
        monkeypatch.setattr(tn.windows_network, "adapter_stats", lambda name: {"rx": 100, "tx": 200})
        monkeypatch.setattr(tn.windows_network, "adapter_luid", lambda name: 4)
        monkeypatch.setattr(tn.windows_network, "ras_connected", lambda name: True)
        monkeypatch.setattr(tn.subprocess, "run", lambda *args, **kwargs: pytest.fail("spawned subprocess"))
        wg = tn.WireGuardTunnel("test")
        assert wg.stats() == {"rx": 100, "tx": 200}
        assert wg.alive()
        ras = tn.NativeL2tpTunnel("test")
        assert ras.stats() == {"rx": 100, "tx": 200}
        assert ras.alive()

    def test_windows_ping_uses_native_api(self, monkeypatch):
        from cslvpn_client import speedtest, windows_network

        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        monkeypatch.setattr(speedtest, "is_windows", lambda: True)
        monkeypatch.setattr(windows_network, "icmp_ping", lambda ip, timeout: 12.0)
        monkeypatch.setattr(speedtest.subprocess, "run", lambda *args, **kwargs: pytest.fail("spawned ping"))
        assert speedtest.icmp_ping("127.0.0.1") == 12.0

    def test_stats_failure_does_not_block_heartbeat(self, monkeypatch):
        from cslvpn_client.core import ClientCore, NetworkSession, Status
        from cslvpn_client.settings import ClientState, NetworkProfile

        profile = NetworkProfile(slug="test", member_id=1, agent_token="token")
        core = ClientCore(state=ClientState())
        session = NetworkSession("test", profile)
        session.status = Status("connected")
        session.stats = {"rx": 5, "tx": 7}
        class BrokenTunnel:
            def stats(self):
                raise OSError("unavailable")
        session.tunnel = BrokenTunnel()
        core.sessions["test"] = session
        sent = []
        monkeypatch.setattr(core.api, "heartbeat", lambda *a, **kw: sent.append((a, kw)))
        core.send_heartbeat("test")
        assert sent and sent[0][0][2:4] == (5, 7)

    def test_ras_enumeration_resizes_and_matches_name(self, monkeypatch):
        import ctypes
        from types import SimpleNamespace
        from cslvpn_client import windows_network as wn

        class Function:
            def __init__(self):
                self.calls = 0
            def __call__(self, entries, size, count):
                self.calls += 1
                assert entries[0].size == ctypes.sizeof(wn.RasConn)
                if self.calls == 1:
                    ctypes.cast(size, ctypes.POINTER(wn.U32))[0] = 2 * ctypes.sizeof(wn.RasConn)
                    return 603
                entries[0].entry = "another"
                entries[1].entry = "CSL-VPN test"
                ctypes.cast(count, ctypes.POINTER(wn.U32))[0] = 2
                return 0
        function = Function()
        monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **kw: SimpleNamespace(
            RasEnumConnectionsW=function), raising=False)
        assert wn.ras_connected("csl-vpn TEST")
        assert function.calls == 2

    def test_ras_errors_do_not_count_as_disconnected(self, monkeypatch):
        import ctypes
        from types import SimpleNamespace
        from cslvpn_client import windows_network as wn

        class Function:
            def __call__(self, *args):
                return 5
        monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **kw: SimpleNamespace(
            RasEnumConnectionsW=Function()), raising=False)
        with pytest.raises(OSError):
            wn.ras_connected("name")


class TestOfficeMode:
    CONFIG = ("[Interface]\nPrivateKey = secret\nAddress = 10.93.0.4/32\n\n"
              "[Peer]\nPublicKey = server-key\nPresharedKey = secret-psk\n"
              "AllowedIPs = 10.93.0.0/24, 10.254.100.0/24, 192.168.11.0/24\n"
              "Endpoint = v.csl.by:51821\nPersistentKeepalive = 25\n")

    def test_office_config_preserves_secrets_port_and_vpn_routes(self):
        from cslvpn_client.office import office_wireguard_config

        output = office_wireguard_config(self.CONFIG, "10.254.100.252", "10.93.0.0/24", "10.93.0.4")
        assert "Endpoint = 10.254.100.252:51821" in output
        assert "AllowedIPs = 10.93.0.0/24, 192.168.11.0/24" in output
        assert "PrivateKey = secret" in output and "PresharedKey = secret-psk" in output
        assert "PersistentKeepalive = 25" in output
        assert "Endpoint = v.csl.by:51821" in self.CONFIG

    @pytest.mark.parametrize("bad", ["v.csl.by", "37.17.55.196", "::1", "127.0.0.1", "", "1.1.1.1"])
    def test_bad_office_addresses_rejected(self, bad):
        from cslvpn_client.office import office_wireguard_config

        with pytest.raises(ValueError):
            office_wireguard_config(self.CONFIG, bad)

    def test_never_discard_vpn_route_or_full_tunnel(self):
        from cslvpn_client.office import office_wireguard_config

        overlapping = self.CONFIG.replace("10.254.100.0/24", "10.0.0.0/8")
        with pytest.raises(ValueError, match="широкий маршрут"):
            office_wireguard_config(overlapping, "10.254.100.252", "10.93.0.0/24", "10.93.0.4")
        full_tunnel = self.CONFIG.replace("10.93.0.0/24, 10.254.100.0/24, 192.168.11.0/24", "0.0.0.0/0")
        with pytest.raises(ValueError, match="широкий маршрут"):
            office_wireguard_config(full_tunnel, "10.254.100.252", "10.93.0.0/24", "10.93.0.4")

    def test_multiple_peers_and_bad_port_rejected(self):
        from cslvpn_client.office import office_wireguard_config

        with pytest.raises(ValueError, match="одним сервером"):
            office_wireguard_config(self.CONFIG + "\n[Peer]\nPublicKey = x\n", "10.254.100.252")
        with pytest.raises(ValueError, match="порт"):
            office_wireguard_config(self.CONFIG.replace("v.csl.by:51821", "v.csl.by:bad"), "10.254.100.252")

    def test_profile_settings_persist_and_old_profile_defaults(self, tmp_path):
        from cslvpn_client.settings import ClientState, NetworkProfile

        state = ClientState()
        state.networks["x"] = NetworkProfile(slug="x", office_mode=True, office_host="10.0.0.4")
        path = tmp_path / "profile.json"
        state.save(path)
        restored = ClientState.load(path)
        assert restored.networks["x"].office_mode is True
        assert restored.networks["x"].office_host == "10.0.0.4"
        assert NetworkProfile(slug="old").office_mode is False

    def test_core_uses_office_config_without_mutating_server_profile(self, core, monkeypatch):
        from cslvpn_client.tunnel import tunnel_key
        from cslvpn_client.settings import data_dir as client_data_dir

        res = _enroll(core, _open_networks(core)[0])
        slug = res["network"]["slug"]
        profile = core.state.networks[slug]
        original = self.CONFIG.replace("10.93.0.0/24", profile.network_cidr)
        monkeypatch.setattr(core.api, "config", lambda *a, **kw: {"configs": {"wireguard": {"config": original}}})
        monkeypatch.setattr(core, "_ensure_monitor", lambda: None)
        monkeypatch.setattr(core, "_start_listener", lambda session: None)
        profile.office_mode = True
        profile.office_host = "10.254.100.252"
        assert core.connect(slug).state == "connected"
        saved = (client_data_dir() / "wireguard" / f"cslvpn-{tunnel_key(slug)}.conf").read_text()
        assert "Endpoint = 10.254.100.252:51821" in saved
        assert "10.254.100.0/24" not in saved
        assert profile.configs["wireguard"]["config"] == original
        core.disconnect(slug)
        profile.office_mode = False
        assert core.connect(slug).state == "connected"
        assert (client_data_dir() / "wireguard" / f"cslvpn-{tunnel_key(slug)}.conf").read_text() == original
        core.disconnect(slug)

    def test_offline_reconnect_uses_original_cached_config(self, core, monkeypatch):
        from cslvpn_client.api import ApiError
        from cslvpn_client.settings import data_dir as client_data_dir
        from cslvpn_client.tunnel import tunnel_key

        res = _enroll(core, _open_networks(core)[0])
        slug = res["network"]["slug"]
        profile = core.state.networks[slug]
        original = self.CONFIG.replace("10.93.0.0/24", profile.network_cidr)
        profile.configs = {"wireguard": {"config": original}}
        profile.office_mode = True
        def unavailable(*args, **kwargs):
            raise ApiError("offline")
        monkeypatch.setattr(core, "refresh_config", unavailable)
        monkeypatch.setattr(core, "_ensure_monitor", lambda: None)
        monkeypatch.setattr(core, "_start_listener", lambda session: None)
        assert core.connect(slug, reconnect=True).state == "connected"
        path = client_data_dir() / "wireguard" / f"cslvpn-{tunnel_key(slug)}.conf"
        assert "Endpoint = 10.254.100.252:51821" in path.read_text()
        assert profile.configs["wireguard"]["config"] == original
        core.disconnect(slug)

    def test_wireguard_waits_for_old_windows_service(self, tmp_path, monkeypatch):
        from cslvpn_client import tunnel as tn

        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        monkeypatch.setattr(tn, "is_windows", lambda: True)
        monkeypatch.setattr(tn, "is_admin", lambda: True)
        monkeypatch.setattr(tn, "wireguard_exe", lambda: "wireguard.exe")
        monkeypatch.setattr(tn, "data_dir", lambda: tmp_path)
        calls = []
        monkeypatch.setattr(tn, "_run", lambda cmd: calls.append(cmd[1]) or tn.TunnelResult(True, "ok"))
        states = iter([True, True, False])
        monkeypatch.setattr(tn.windows_network, "service_exists", lambda name: next(states))
        monkeypatch.setattr(tn.time, "sleep", lambda n: None)
        assert tn.WireGuardTunnel("test").up(self.CONFIG).ok
        assert calls == ["/uninstalltunnelservice", "/installtunnelservice"]

    def test_office_mode_rejects_other_protocols(self, core):
        from cslvpn_client.settings import NetworkProfile

        slug = "office-l2tp"
        core.state.networks[slug] = NetworkProfile(slug=slug, member_id=100, agent_token="token", office_mode=True,
                                                 protocol="l2tp-ipsec")
        configs = {"l2tp-ipsec": {"config": "[L2TP]\nServer=v.csl.by\n"}}
        tunnel, error = core._prepare_tunnel(slug, configs, "l2tp-ipsec")
        assert tunnel is None and "только для WireGuard" in error

    def test_conflicting_vpn_subnet_rejected(self):
        from cslvpn_client.office import office_wireguard_config

        with pytest.raises(ValueError, match="пересекается"):
            office_wireguard_config(self.CONFIG, "10.254.100.252", "10.254.100.0/24")

    def test_service_timeout_does_not_install_a_second_tunnel(self, tmp_path, monkeypatch):
        from cslvpn_client import tunnel as tn

        monkeypatch.delenv("CSLVPN_DRY_RUN", raising=False)
        monkeypatch.setattr(tn, "is_windows", lambda: True)
        monkeypatch.setattr(tn, "is_admin", lambda: True)
        monkeypatch.setattr(tn, "wireguard_exe", lambda: "wireguard.exe")
        monkeypatch.setattr(tn, "data_dir", lambda: tmp_path)
        calls = []
        monkeypatch.setattr(tn, "_run", lambda cmd: calls.append(cmd[1]) or tn.TunnelResult(True, "ok"))
        monkeypatch.setattr(tn.windows_network, "service_exists", lambda name: True)
        clock = iter([0.0, 16.0])
        monkeypatch.setattr(tn.time, "monotonic", lambda: next(clock))
        result = tn.WireGuardTunnel("test").up(self.CONFIG)
        assert not result.ok and "удаляется" in result.message
        assert calls == ["/uninstalltunnelservice"]


def test_core_serializes_profile_writes(monkeypatch):
    import threading
    import time
    from cslvpn_client.core import ClientCore
    from cslvpn_client.settings import ClientState

    active = 0
    max_active = 0
    lock = threading.Lock()
    def fake_save(self):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.01)
        with lock:
            active -= 1
    monkeypatch.setattr(ClientState, 'save', fake_save)
    core = ClientCore(state=ClientState())
    threads = [threading.Thread(target=core.save) for _ in range(10)]
    for thread in threads: thread.start()
    for thread in threads: thread.join(timeout=2)
    assert all(not thread.is_alive() for thread in threads)
    assert max_active == 1
