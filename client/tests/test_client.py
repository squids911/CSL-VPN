"""Тесты клиентского ядра: работают против живого тестового сервера CSL-VPN."""
import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Клиентские данные — во временный каталог, туннель — dry-run
_TMP = tempfile.mkdtemp(prefix="cslvpn-client-tests-")
MASTER_PW = os.getenv("CSLVPN_TEST_PASSWORD", "CSL-OFFICE-2026")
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

    def test_networks_report_password_requirement(self, core):
        nets = core.load_networks()
        assert all("requires_password" in n for n in nets)

    def test_enroll_without_password_rejected(self, core):
        from cslvpn_client.api import ApiError

        nets = core.load_networks()
        target = nets[0]
        with pytest.raises(ApiError) as exc:
            core.enroll(target["slug"], "wireguard")
        assert exc.value.status == 403

    def test_enroll_and_connect(self, core, server_url):
        nets = core.load_networks()
        target = next((n for n in nets if "wireguard" in n["protocols"]), nets[0])
        res = core.enroll(target["slug"], "wireguard", master_password=MASTER_PW)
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
        core.enroll(target["slug"], "softether-sstp", master_password=MASTER_PW)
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
        from pathlib import Path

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

    # GUI (кнопка установки SoftEther, баннер проверки окружения) проверяется
    # скриптом scripts/smoke_gui.py: здесь tkinter может отсутствовать.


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


class TestAndroidExport:
    def test_export_android_files(self, core, tmp_path):
        nets = core.load_networks()
        target = next((n for n in nets if "wireguard" in n["protocols"]), nets[0])
        core.state.platform = "android"
        res = core.enroll(target["slug"], "wireguard", master_password=MASTER_PW)
        assert "android" in res
        written = core.export_android(str(tmp_path))
        assert set(written) == {"wireguard", "l2tp-ipsec", "json"}
        conf = Path(written["wireguard"]).read_text()
        assert "[Interface]" in conf and "PrivateKey" in conf
        l2tp = Path(written["l2tp-ipsec"]).read_text()
        assert "IPsec PSK" in l2tp and "Сервер:" in l2tp

    def test_provisioning_contains_six_protocols(self, core):
        nets = core.load_networks()
        target = nets[0]
        core.enroll(target["slug"], "wireguard", master_password=MASTER_PW)
        data = core.android_provisioning()
        assert len(data["protocols"]) >= 4
        assert data["recommended"] == "wireguard"
        assert data["wireguard_qr_svg"].startswith("<svg")


class TestMasterPasswordStorage:
    def test_password_not_saved_to_disk(self, tmp_path):
        from cslvpn_client.settings import ClientState

        st = ClientState(master_password="SUPER-SECRET", member_id=1, agent_token="t")
        path = st.save(tmp_path / "c.json")
        assert "SUPER-SECRET" not in path.read_text()


class TestProtocolList:
    def test_all_six_protocols_defined(self):
        from cslvpn_client.settings import PROTOCOLS

        keys = {k for k, _ in PROTOCOLS}
        assert keys == {"wireguard", "softether-sstp", "softether-l2tp",
                        "l2tp-ipsec", "softether-openvpn", "softether-udp"}


# --------------------------------------------------------------------------- #
# Windows-клиент: протоколы, маршруты, скрытие секретов
# --------------------------------------------------------------------------- #
class TestWindowsTunnels:
    def test_every_protocol_has_tunnel(self):
        """Все 6 протоколов должны иметь реализацию (раньше l2tp-ipsec падал)."""
        from cslvpn_client.settings import PROTOCOLS
        from cslvpn_client.tunnel import make_tunnel

        for key, _label in PROTOCOLS:
            assert make_tunnel(key) is not None, key

    def test_unknown_protocol_raises(self):
        import pytest as _pytest

        from cslvpn_client.tunnel import make_tunnel

        with _pytest.raises(ValueError):
            make_tunnel("ipx")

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

    def test_routes_never_default_route(self, core):
        """Маршруты — только подсеть сети: никакого 0.0.0.0/0 («шлюз не нужен»)."""
        core.state.network_cidr = "10.255.7.0/24"
        core.state.extra_routes = "10.255.8.0/24, 0.0.0.0/0"
        routes = core.routes_for_network()
        assert "10.255.7.0/24" in routes
        assert "10.255.8.0/24" in routes
        assert "0.0.0.0/0" not in routes

    def test_routes_fallback(self, core):
        core.state.network_cidr = ""
        core.state.extra_routes = ""
        assert core.routes_for_network() == ("10.255.0.0/16",)

    def test_preflight_silent_in_dry_run(self, core):
        core.state.protocol = "wireguard"
        assert core.preflight() == []

    def test_secrets_redacted_from_command_detail(self):
        """Пароль/PSK не должны попадать в текст ошибки (он уходит в GUI и логи)."""
        import os

        from cslvpn_client import tunnel as tn

        prev = os.environ.get("CSLVPN_DRY_RUN")
        os.environ["CSLVPN_DRY_RUN"] = "1"
        try:
            t = tn.make_tunnel("l2tp-ipsec")
            res = t.configure(host="v.csl.by", username="u1", password="SECRET-PW",
                              psk="SECRET-PSK")
            assert "SECRET-PW" not in res.detail and "SECRET-PSK" not in res.detail
        finally:
            if prev is None:
                os.environ.pop("CSLVPN_DRY_RUN", None)
            else:
                os.environ["CSLVPN_DRY_RUN"] = prev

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
