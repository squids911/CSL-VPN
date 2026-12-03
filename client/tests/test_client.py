"""Тесты клиентского ядра: работают против живого тестового сервера CSL-VPN."""
import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Клиентские данные — во временный каталог, туннель — dry-run
_TMP = tempfile.mkdtemp(prefix="cslvpn-client-tests-")
os.environ["CSLVPN_CLIENT_DATA"] = _TMP
os.environ.setdefault("CSLVPN_DRY_RUN", "1")


@pytest.fixture(scope="session")
def server_url():
    """Адрес живого сервера из переменной окружения (по умолчанию локальный стенд)."""
    return os.getenv("CSLVPN_TEST_SERVER", "http://127.0.0.1:8000")


@pytest.fixture()
def api(server_url):
    from cslvpn_client.api import ServerApi

    return ServerApi(server_url)


@pytest.fixture()
def core(server_url):
    from cslvpn_client.core import ClientCore
    from cslvpn_client.settings import ClientState

    state = ClientState(server=server_url)
    return ClientCore(state=state, heartbeat_interval=3600)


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
    def test_roundtrip(self, tmp_path):
        from cslvpn_client.settings import ClientState

        path = tmp_path / "client.json"
        st = ClientState(member_id=7, agent_token="t", vpn_ip="10.0.0.2", protocol="wireguard")
        st.save(path)
        loaded = ClientState.load(path)
        assert loaded.member_id == 7 and loaded.vpn_ip == "10.0.0.2"
        assert loaded.enrolled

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


class TestCore:
    def test_load_networks(self, core):
        nets = core.load_networks()
        assert isinstance(nets, list) and nets

    def test_enroll_and_connect(self, core, server_url):
        nets = core.load_networks()
        target = next((n for n in nets if "wireguard" in n["protocols"]), nets[0])
        res = core.enroll(target["slug"], "wireguard")
        assert res["vpn_ip"]
        assert core.state.enrolled
        status = core.connect()
        assert status.state == "connected", status.text
        assert core.state.protocol == "wireguard"
        core.send_heartbeat()
        me = core.api.me(core.state.agent_token)
        assert me["status"] == "online"
        core.disconnect()

    def test_protocol_switch_softether(self, core):
        nets = core.load_networks()
        target = next(n for n in nets if "softether-sstp" in n["protocols"])
        core.enroll(target["slug"], "softether-sstp")
        st = core.connect()
        assert st.state == "connected", st.text
        core.disconnect()

    def test_connect_without_enrollment(self, server_url):
        from cslvpn_client.core import ClientCore
        from cslvpn_client.settings import ClientState

        c = ClientCore(state=ClientState(server=server_url))
        assert c.connect().state == "error"


class TestTunnel:
    def test_wireguard_config_written(self, tmp_path):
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

    def test_softether_account_configure_dry_run(self):
        from cslvpn_client.tunnel import SoftEtherTunnel

        t = SoftEtherTunnel()
        res = t.configure(host="v.csl.by", port=443, hub="CSL_X", username="u", password="p")
        assert res.ok

    def test_l2tp_dry_run(self):
        from cslvpn_client.tunnel import L2TPTunnel

        t = L2TPTunnel()
        assert t.configure(host="v.csl.by", username="u", password="p", psk="k").ok

    def test_factory(self):
        from cslvpn_client.tunnel import L2TPTunnel, SoftEtherTunnel, WireGuardTunnel, make_tunnel

        assert isinstance(make_tunnel("wireguard"), WireGuardTunnel)
        assert isinstance(make_tunnel("softether-sstp"), SoftEtherTunnel)
        assert isinstance(make_tunnel("softether-l2tp"), L2TPTunnel)
        with pytest.raises(ValueError):
            make_tunnel("ipsec-ikev1")


class TestCli:
    def test_networks_output(self, capsys, server_url):
        from cslvpn_client.cli import main

        code = main(["--server", server_url, "networks"])
        out = capsys.readouterr().out
        assert code == 0 and "/24" in out

    def test_status_requires_enrollment(self, server_url):
        from cslvpn_client.cli import main

        # отдельный каталог данных => нет регистрации
        os.environ["CSLVPN_CLIENT_DATA"] = tempfile.mkdtemp()
        assert main(["--server", server_url, "status"]) == 1

    def test_help(self):
        from cslvpn_client.cli import build_parser

        assert build_parser().prog == "cslvpn"
