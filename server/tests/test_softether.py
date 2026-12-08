"""SoftEther: разбор вывода vpncmd, адаптер и reconciler (на модели сервера)."""
import pathlib
import re
import subprocess

import pytest
from sqlalchemy import select

from cslvpn import protocols, sync_wireguard
from cslvpn.config import settings
from cslvpn.models import Member, Network
from cslvpn.protocols import ProtocolError, SoftEtherAdapter, _vpncmd_error
from cslvpn.service import create_member, create_network

BRIDGE_LIST = """
VPN Server>BridgeList
BridgeList command - Get List of Local Bridge Connection
Number|Virtual Hub Name|Network Adapter or Tap Device Name|Status
------+----------------+----------------------------------+---------
1     |CSL_PROBE       |csl99                             |Operating
The command completed successfully.
"""

DHCP_GET = """
Item                           |Value
-------------------------------+--------------------
Use Virtual DHCP Function      |Yes
Start Distribution Address Band|10.99.0.130
End Distribution Address Band  |10.99.0.253
Subnet Mask                    |255.255.255.128
Lease Limit (Seconds)          |7200
Default Gateway Address        |10.99.0.129
DNS Server Address 1           |10.254.100.5
DNS Server Address 2           |None
Domain Name                    |
Save NAT and DHCP Operation Log|Yes
Static Routing Table to Push   |
"""


@pytest.fixture()
def set_setting():
    """Временно меняет поля замороженного Settings (monkeypatch его не умеет)."""
    saved: dict = {}

    def _set(name: str, value) -> None:
        if name not in saved:
            saved[name] = getattr(settings, name)
        object.__setattr__(settings, name, value)

    yield _set
    for name, value in saved.items():
        object.__setattr__(settings, name, value)


class TestParsing:
    def test_table(self):
        rows = protocols._vpncmd_table(BRIDGE_LIST)
        assert rows == [{
            "Number": "1", "Virtual Hub Name": "CSL_PROBE",
            "Network Adapter or Tap Device Name": "csl99", "Status": "Operating",
        }]

    def test_table_without_data(self):
        assert protocols._vpncmd_table("BridgeList command - Get List\n") == []

    def test_rows(self):
        rows = protocols._vpncmd_rows(DHCP_GET)
        assert len(rows) == 1
        assert rows[0]["Start Distribution Address Band"] == "10.99.0.130"

    def test_rows_split_by_separator(self):
        out = ("Item            |Value\n"
               "----------------+-----------------\n"
               "Virtual Hub Name|CSL_A\n"
               "----------------+-----------------\n"
               "Virtual Hub Name|CSL_B\n"
               "----------------+-----------------\n")
        assert [r["Virtual Hub Name"] for r in protocols._vpncmd_rows(out)] == ["CSL_A", "CSL_B"]

    def test_cert_key_pair_ok(self, tmp_path):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
        from cryptography.x509.oid import NameOID
        from datetime import datetime, timedelta, timezone

        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v.csl.by")])
        now = datetime.now(timezone.utc)

        def make(cn: str, key, before_min: int = 1, after_days: int = 30):
            return (x509.CertificateBuilder()
                    .subject_name(name).issuer_name(name)
                    .public_key(key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=before_min))
                    .not_valid_after(now + timedelta(days=after_days))
                    .sign(key, hashes.SHA256()))

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_path = tmp_path / "key.pem"
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))

        def write(cert, name="cert.pem"):
            path = tmp_path / name
            path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            return path

        good = write(make("v.csl.by", key))
        assert protocols.cert_key_pair_ok(good, key_path) == (True, "")

        # чужой ключ к тому же сертификату
        assert protocols.cert_key_pair_ok(good, tmp_path / "missing.pem")[0] is False
        other_path = tmp_path / "other.pem"
        other_path.write_bytes(other.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        ok, why = protocols.cert_key_pair_ok(good, other_path)
        assert ok is False and "не соответствует" in why

        # просроченный сертификат
        expired = write(make("v.csl.by", key, before_min=2 * 24 * 60, after_days=-1),
                        "expired.pem")
        assert protocols.cert_key_pair_ok(expired, key_path)[0] is False

        # мусор вместо PEM
        junk = tmp_path / "junk.pem"
        junk.write_text("not a certificate\n")
        assert protocols.cert_key_pair_ok(junk, key_path)[0] is False

        # ECDSA — так выпускает Let's Encrypt в Nginx Proxy Manager
        ec_key = ec.generate_private_key(ec.SECP384R1())
        ec_path = tmp_path / "ec-key.pem"
        ec_path.write_bytes(ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        assert protocols.cert_key_pair_ok(write(make("v.csl.by", ec_key), "ec.pem"), ec_path) == (True, "")

        # ключ чужого типа к сертификату ECDSA
        ok, why = protocols.cert_key_pair_ok(write(make("v.csl.by", ec_key), "ec.pem"), key_path)
        assert ok is False and "не соответствует" in why

        # Ed25519 SoftEther не обслуживает
        ed_key = ed25519.Ed25519PrivateKey.generate()
        ed_path = tmp_path / "ed-key.pem"
        ed_path.write_bytes(ed_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        ed_cert = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name)
                   .public_key(ed_key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(days=30))
                   .sign(ed_key, None))
        ok, why = protocols.cert_key_pair_ok(write(ed_cert, "ed.pem"), ed_path)
        assert ok is False and "RSA и ECDSA" in why

    def test_row_get_ignores_case_and_spaces(self):
        row = {"start distribution address band": "10.99.0.130"}
        assert protocols._row_get(row, "Start Distribution Address Band") == "10.99.0.130"
        assert protocols._row_get(row, "Subnet Mask", "—") == "—"

    def test_ports(self):
        out = "-----------+---------\nTCP 443    |Listening\nTCP 4443   |Listening\n"
        assert protocols._vpncmd_ports(out) == {443, 4443}

    def test_routes_normalised(self):
        assert protocols._routes("10.0.0.0/255.0.0.0/10.0.0.1, 10.1.0.0/255.255.0.0/10.0.0.1") == {
            "10.0.0.0/255.0.0.0/10.0.0.1", "10.1.0.0/255.255.0.0/10.0.0.1"}


class TestIpsec:
    def test_invalid_psk_rejected(self, monkeypatch):
        monkeypatch.setattr(protocols, "_vpncmd", lambda *c, **k: pytest.fail("vpncmd вызван"))
        with pytest.raises(ProtocolError, match="PSK"):
            protocols.se_configure_ipsec(enabled=True, psk="short", default_hub="HUB")
        with pytest.raises(ProtocolError, match="PSK"):
            protocols.se_configure_ipsec(enabled=True, psk="with space 123", default_hub="HUB")

    def test_already_configured_is_noop(self, monkeypatch):
        out = ("Item|Value\n"
               "L2TP over IPsec Server Function Enabled|Yes\n"
               "IPsec Pre-Shared Key String|Pr0be7xQ\n"
               "Name of Default Virtual Hub|CSL_TEST\n")
        monkeypatch.setattr(protocols, "_vpncmd", lambda *c, **k: out)
        assert protocols.se_configure_ipsec(enabled=True, psk="Pr0be7xQ",
                                            default_hub="CSL_TEST") is False


class TestClientProfiles:
    def _adapter(self, tmp_path, set_setting):
        set_setting("data_dir", tmp_path)
        return SoftEtherAdapter("CSL_TEST", "lab")

    def test_l2tp_profile(self, tmp_path, set_setting):
        text = self._adapter(tmp_path, set_setting).render_client_profile(
            host="v.csl.by", port=1701, username="u123", password="p456",
            protocol="softether-l2tp", psk="Pr0be7xQ")
        assert "Server=v.csl.by" in text
        assert "Username=u123@CSL_TEST" in text
        assert "PreSharedKey=Pr0be7xQ" in text

    def test_sstp_profile(self, tmp_path, set_setting):
        text = self._adapter(tmp_path, set_setting).render_client_profile(
            host="v.csl.by", port=4443, username="u123", password="p456", protocol="softether-sstp")
        assert "Server=v.csl.by:4443" in text and "Hub=CSL_TEST" in text

    def test_native_client_profile_includes_cert_as_comments(self, tmp_path, set_setting):
        adapter = self._adapter(tmp_path, set_setting)
        (tmp_path / "softether").mkdir(exist_ok=True)
        (tmp_path / "softether" / "server_cert.pem").write_text(
            "-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----", encoding="utf-8")
        text = adapter.render_client_profile(
            host="v.csl.by", port=5555, username="u123", password="p456", protocol="softether-udp")
        assert "# CSL-Server-Cert: -----BEGIN CERTIFICATE-----\n" in text
        assert "# CSL-Server-Cert: QUJDRA==\n" in text
        assert "# CSL-Server-Cert: -----END CERTIFICATE-----\n" in text
        assert "Password=p456\n" in text

    def test_native_client_profile_without_cert_has_no_fake_certificate(self, tmp_path, set_setting):
        text = self._adapter(tmp_path, set_setting).render_client_profile(
            host="v.csl.by", port=5555, username="u123", password="p456", protocol="softether-udp")
        assert "CSL-Server-Cert" not in text

    def test_openvpn_profile_without_cert(self, tmp_path, set_setting):
        text = self._adapter(tmp_path, set_setting).render_client_profile(
            host="v.csl.by", port=1194, username="u123", password="p456",
            protocol="softether-openvpn")
        block = text.split("<auth-user-pass>\n", 1)[1].split("\n</auth-user-pass>", 1)[0]
        assert block.splitlines() == ["u123@CSL_TEST", "p456"]  # без префиксов username=/password=
        assert "\n<ca>\n" not in text and "ВНИМАНИЕ" in text

    def test_openvpn_profile_with_cert(self, tmp_path, set_setting):
        adapter = self._adapter(tmp_path, set_setting)
        (tmp_path / "softether").mkdir(exist_ok=True)
        (tmp_path / "softether" / "server_cert.pem").write_text(
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", encoding="utf-8")
        text = adapter.render_client_profile(
            host="v.csl.by", port=1194, username="u123", password="p456",
            protocol="softether-openvpn")
        assert "<ca>\n-----BEGIN CERTIFICATE-----" in text


# --------------------------------------------------------------------------- #
# Модель SoftEther для проверки reconciler
# --------------------------------------------------------------------------- #
HUB_COMMANDS = {
    "SecureNatEnable", "SecureNatHostGet", "SecureNatHostSet", "DhcpGet", "DhcpSet",
    "DhcpEnable", "NatGet", "NatEnable", "NatDisable", "UserList", "UserCreate",
    "UserPasswordSet", "UserPolicySet", "UserDelete", "SessionList", "UserGet",
}


class FakeSoftEther:
    def __init__(self):
        self.hubs: dict[str, dict] = {}
        self.bridges: dict[str, str] = {}
        self.listeners: set[int] = {443, 992, 1194, 5555}
        self.ipsec = {"l2tp": "No", "raw": "No", "etherip": "No", "psk": "", "hub": "DEFAULT"}
        self.tap_addrs: dict[str, set[str]] = {}
        # TAP появляется не сразу после BridgeCreate: сколько вызовов ip ещё «не видят» его
        self.tap_missing: dict[str, int] = {}
        self.current_hub = ""
        self.calls: list[str] = []
        self.restarts = 0

    # --- инфраструктура ---
    @staticmethod
    def _rows(rows: list[dict]) -> str:
        # как в vpncmd: заголовок, разделитель, затем записи через разделитель
        out = ["Item            |Value", "----------------+-----------------"]
        for row in rows:
            out += [f"{k}|{v}" for k, v in row.items()]
            out.append("----------------+-----------------")
        return "\n".join(out) + "\n"

    @staticmethod
    def _params(cmd: str) -> dict[str, str]:
        return {k: v.strip('"') for k, v in re.findall(r"/(\w+):(\S+)", cmd)}

    def _hub(self, name: str) -> dict:
        return self.hubs[name]

    def vpncmd(self, *cmds: str, timeout: int = 30, cwd=None) -> str:
        self.calls.extend(cmds)
        out = [self._run(cmd, cwd) for cmd in cmds]
        text = "\n".join(out)
        bad = _vpncmd_error(text)
        if bad:
            raise ProtocolError(bad)
        return text

    def _run(self, cmd: str, cwd=None) -> str:
        cmd = cmd.strip()
        head, _, arg = cmd.partition(" ")
        arg = arg.strip()
        if head == "Hub":
            hub, _, sub = arg.partition(" ")
            self.current_hub = hub.strip()
            return self._hub_cmd(self.current_hub, sub.strip()) if sub.strip() else ""
        # Команды хаба выполняются в контексте последнего «Hub <имя>» — как в vpncmd
        if head in HUB_COMMANDS:
            return self._hub_cmd(self.current_hub, cmd)
        if head == "HubList":
            return self._rows([{"Virtual Hub Name": h} for h in sorted(self.hubs)])
        if head == "HubCreate":
            self.hubs.setdefault(arg, {
                "securenat": False,
                "host": {"MAC Address": "5E-77-9E-83-D6-6F", "IP Address": "192.168.30.1",
                         "Subnet Mask": "255.255.255.0"},
                "dhcp": {"on": "No", "start": "192.168.30.10", "end": "192.168.30.200",
                         "mask": "255.255.255.0", "gw": "None", "dns1": "None", "dns2": "None",
                         "routes": ""},
                "nat": "No",
                "users": {},
            })
            return "The command completed successfully."
        if head == "HubDelete":
            self.hubs.pop(arg, None)
            self.bridges.pop(arg, None)
            return "The command completed successfully."
        if head == "BridgeList":
            if not self.bridges:
                return "BridgeList command - Get List of Local Bridge Connection\n"
            lines = ["Number|Virtual Hub Name|Network Adapter or Tap Device Name|Status",
                     "------+----------------+----------------------------------+---------"]
            for i, (hub, dev) in enumerate(sorted(self.bridges.items()), 1):
                lines.append(f"{i}|{hub}|{dev}|Operating")
            return "\n".join(lines) + "\n"
        if head == "BridgeCreate":
            hub, dev = arg.split()[0], re.search(r"/DEVICE:(\S+)", arg).group(1)
            self.bridges[hub] = dev
            self.tap_missing[f"tap_{dev.lower()}"[:15]] = 2  # устройство появится не сразу
            return "The command completed successfully."
        if head == "BridgeDelete":
            self.bridges.pop(arg.split()[0], None)
            return "The command completed successfully."
        if head == "ListenerList":
            return "".join(f"TCP {p}|Listening\n" for p in sorted(self.listeners))
        if head == "ListenerCreate":
            self.listeners.add(int(arg))
            return "The command completed successfully."
        if head == "ListenerDelete":
            self.listeners.discard(int(arg))
            return "The command completed successfully."
        if head == "IPsecGet":
            return self._rows([{
                "L2TP over IPsec Server Function Enabled": self.ipsec["l2tp"],
                "Raw L2TP Server Function Enabled": self.ipsec["raw"],
                "EtherIP / L2TPv3 over IPsec Server Function Enabled": self.ipsec["etherip"],
                "IPsec Pre-Shared Key String": self.ipsec["psk"],
                "Name of Default Virtual Hub": self.ipsec["hub"],
            }])
        if head == "IPsecEnable":
            p = self._params(cmd)
            self.ipsec.update({
                "l2tp": "Yes" if p.get("L2TP") == "yes" else "No",
                "raw": "Yes" if p.get("L2TPRAW") == "yes" else "No",
                "etherip": "Yes" if p.get("ETHERIP") == "yes" else "No",
                "psk": p.get("PSK", ""),
            })
            # SoftEther применяет /DEFAULTHUB, только если такой хаб уже существует
            if p.get("DEFAULTHUB", "") in self.hubs:
                self.ipsec["hub"] = p["DEFAULTHUB"]
            return "The command completed successfully."
        if head == "ServerCertGet":
            # vpncmd сохраняет сертификат в файл, имя — первый аргумент команды
            target = pathlib.Path(cwd or ".") / cmd.split(None, 1)[1]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("-----BEGIN CERTIFICATE-----\nMIIBfake\n"
                              "-----END CERTIFICATE-----\n", encoding="utf-8")
            return "The command completed successfully."
        raise AssertionError(f"неожиданная команда vpncmd: {cmd!r}")

    def _hub_cmd(self, hub: str, cmd: str) -> str:
        if not cmd:  # «Hub <имя>» без команды — выбор хаба
            return ""
        head, _, arg = cmd.partition(" ")
        arg = arg.strip()
        if hub not in self.hubs and head not in {"UserCreate"}:
            return "Error occurred. (Error code: 4)\nThe specified Virtual Hub does not exist."
        if head == "SecureNatEnable":
            self._hub(hub)["securenat"] = True
            return "The command completed successfully."
        if head == "SecureNatHostGet":
            if not self._hub(hub)["securenat"]:
                # как в SoftEther: настройки отдаются и при выключенном SecureNAT
                return self._rows([{"MAC Address": "00-00-00-00-00-00",
                                    "IP Address": "192.168.30.1",
                                    "Subnet Mask": "255.255.255.0"}])
            return self._rows([self._hub(hub)["host"]])
        if head == "SecureNatHostSet":
            p = self._params(cmd)
            self._hub(hub)["host"].update({"IP Address": p["IP"], "Subnet Mask": p["MASK"]})
            return "The command completed successfully."
        if head == "DhcpGet":
            d = self._hub(hub)["dhcp"]
            return self._rows([{
                "Use Virtual DHCP Function": d["on"],
                "Start Distribution Address Band": d["start"],
                "End Distribution Address Band": d["end"],
                "Subnet Mask": d["mask"],
                "Lease Limit (Seconds)": "7200",
                "Default Gateway Address": d["gw"],
                "DNS Server Address 1": d["dns1"],
                "DNS Server Address 2": d["dns2"],
                "Domain Name": "",
                "Save NAT and DHCP Operation Log": "Yes",
                "Static Routing Table to Push": d["routes"],
            }])
        if head == "DhcpSet":
            p = self._params(cmd)
            d = self._hub(hub)["dhcp"]
            d.update({"start": p.get("START", d["start"]), "end": p.get("END", d["end"]),
                      "mask": p.get("MASK", d["mask"]), "gw": p.get("GW", d["gw"]),
                      "dns1": p.get("DNS", d["dns1"]), "dns2": p.get("DNS2", d["dns2"]),
                      "routes": "" if p.get("PUSHROUTE") == "none" else p.get("PUSHROUTE", d["routes"])})
            return "The command completed successfully."
        if head == "DhcpEnable":
            self._hub(hub)["dhcp"]["on"] = "Yes"
            return "The command completed successfully."
        if head == "NatGet":
            return self._rows([{"Use Virtual NAT Function": self._hub(hub)["nat"],
                                "MTU Value": "1500"}])
        if head == "NatEnable":
            self._hub(hub)["nat"] = "Yes"
            return "The command completed successfully."
        if head == "NatDisable":
            self._hub(hub)["nat"] = "No"
            return "The command completed successfully."
        if head == "UserList":
            return self._rows([
                {"User Name": u, "Full Name": u, "Description": v.get("note", ""),
                 "Auth Method": "Password Authentication", "Num Logins": "1"}
                for u, v in self._hub(hub)["users"].items()
            ])
        if head == "UserCreate":
            self.hubs.setdefault(hub, self.hubs.get(hub, {
                "securenat": False, "host": {}, "dhcp": {}, "nat": "No", "users": {}}))
            self._hub(hub)["users"][arg.split()[0]] = {"note": "CSL-VPN", "password": "", "access": True}
            return "The command completed successfully."
        if head == "UserPasswordSet":
            self._hub(hub)["users"][arg.split()[0]]["password"] = self._params(cmd)["PASSWORD"]
            return "The command completed successfully."
        if head == "UserPolicySet":
            name = arg.split()[0]
            self._hub(hub)["users"][name]["access"] = self._params(cmd)["VALUE"] == "yes"
            return "The command completed successfully."
        if head == "UserDelete":
            self._hub(hub)["users"].pop(arg, None)
            return "The command completed successfully."
        if head == "SessionList":
            rows = [{"Session Name": "SID-LOCALBRIDGE-2", "User Name": "Local Bridge"}]
            if self._hub(hub)["securenat"]:
                rows.insert(0, {"Session Name": "SID-SECURENAT-1", "User Name": "SecureNAT"})
            rows += [{"Session Name": f"SID-{u}-[L2TP]-3", "User Name": u}
                     for u in self._hub(hub)["users"]]
            return self._rows(rows)
        if head == "UserGet":
            return self._rows([{
                "User Name": arg, "Description": "CSL-VPN",
                "Incoming Unicast Total Size": "1200 bytes",
                "Incoming Broadcast Total Size": "300 bytes",
                "Outgoing Unicast Total Size": "800 bytes",
                "Outgoing Broadcast Total Size": "100 bytes",
                "Number of Logins": "2",
            }])
        raise AssertionError(f"неожиданная команда хаба: {cmd!r}")

    def ip(self, args: list[str], **kwargs) -> subprocess.CompletedProcess:
        self.calls.append(" ".join(args))
        if args[:2] == ["ip", "-4"]:
            iface = args[-1]
            if self.tap_missing.get(iface, 0) > 0:
                self.tap_missing[iface] -= 1
                return subprocess.CompletedProcess(args, 1, "", f'Device "{iface}" does not exist.')
            known = {f"tap_{d}" for d in self.bridges.values()} | set(self.tap_addrs)
            if iface not in known:
                return subprocess.CompletedProcess(args, 1, "", f'Device "{iface}" does not exist.')
            text = "".join(f"1: inet {a} brd 0.0.0.0 scope global {iface}\n"
                           for a in sorted(self.tap_addrs.get(iface, set())))
            return subprocess.CompletedProcess(args, 0, text, "")
        if args[:3] == ["ip", "addr", "add"]:
            iface, addr = args[-1], args[3]
            self.tap_addrs.setdefault(iface, set()).add(addr)
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:3] == ["ip", "addr", "del"]:
            self.tap_addrs.get(args[-1], set()).discard(args[3])
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:3] == ["ip", "link", "set"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        raise AssertionError(f"неожиданный вызов ip: {args}")


MUTATING = ("HubCreate", "HubDelete", "BridgeCreate", "BridgeDelete", "ListenerCreate",
            "ListenerDelete", "IPsecEnable", "SecureNatEnable", "SecureNatHostSet", "DhcpSet",
            "DhcpEnable", "NatEnable", "NatDisable", "UserCreate", "UserPasswordSet",
            "UserPolicySet", "UserDelete", "addr add", "addr del")


@pytest.fixture()
def fake_se(monkeypatch, tmp_path, set_setting):
    fake = FakeSoftEther()
    monkeypatch.setattr(protocols, "_vpncmd", fake.vpncmd)
    monkeypatch.setattr(sync_wireguard, "_vpncmd", fake.vpncmd)
    monkeypatch.setattr(protocols.subprocess, "run", fake.ip)
    monkeypatch.setattr(protocols.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(sync_wireguard, "udp_listening", lambda ports: True)

    def _restart(**kwargs) -> bool:
        fake.restarts += 1
        # при перезапуске SoftEther пересоздаёт TAP-устройства мостов (без адресов)
        fake.tap_addrs.clear()
        for dev in fake.bridges.values():
            fake.tap_missing[f"tap_{dev.lower()}"[:15]] = 2
        return True

    monkeypatch.setattr(sync_wireguard, "restart_softether", _restart)
    set_setting("softether_mode", "real")
    set_setting("data_dir", tmp_path)
    set_setting("vpncmd_path", str(tmp_path / "vpncmd"))
    (tmp_path / "vpncmd").write_text("", encoding="utf-8")
    return fake


class TestReconciler:
    def _net(self, db, name="SE-тест", cidr="10.216.0.0/24", **kw):
        net = db.scalar(select(Network).where(Network.name == name))
        if net:
            return net
        return create_network(db, name=name, cidr=cidr, admin="test", **kw)

    def test_full_sync_and_idempotency(self, db, fake_se):
        net = self._net(db)
        member, secrets = create_member(db, network=net, hostname="se-host", admin="test")
        sync_wireguard.sync_softether(db)

        hub = "CSL_SE_TEST"
        assert hub in fake_se.hubs
        assert fake_se.bridges[hub] == f"csl{net.id}"
        assert fake_se.tap_addrs[f"tap_csl{net.id}"] == {"10.216.0.129/25"}
        h = fake_se.hubs[hub]
        assert h["securenat"] is True
        assert h["host"]["IP Address"] == "10.216.0.254"
        assert h["host"]["Subnet Mask"] == "255.255.255.128"
        assert h["dhcp"] == {"on": "Yes", "start": "10.216.0.130", "end": "10.216.0.253",
                             "mask": "255.255.255.128", "gw": "10.216.0.129",
                             "dns1": "1.1.1.1", "dns2": "8.8.8.8", "routes": ""}
        assert h["nat"] == "No"  # маршрутизацией занимается ядро
        assert h["users"][member.se_username]["password"] == secrets["se_password"]
        assert 4443 in fake_se.listeners
        assert fake_se.ipsec["l2tp"] == "Yes"
        assert fake_se.ipsec["psk"] == settings.l2tp_psk
        # хаб по умолчанию для IPsec — первый по порядку сетей с включённым L2TP;
        # IPsec настраивается после создания хабов, иначе /DEFAULTHUB игнорируется
        l2tp_hubs = [sync_wireguard._hub_of(net, ls)
                     for net, ls, _ in sync_wireguard._softether_plans(db)
                     if any(l.protocol == "softether-l2tp" for l in ls)]
        assert l2tp_hubs and fake_se.ipsec["hub"] == l2tp_hubs[0]
        assert hub in l2tp_hubs
        assert fake_se.calls.index(f"HubCreate {l2tp_hubs[0]}") < next(
            i for i, c in enumerate(fake_se.calls) if c.startswith("IPsecEnable"))
        assert fake_se.ipsec["raw"] == "No"  # L2TP без IPsec не включается
        assert fake_se.restarts == 1
        assert (settings.data_dir / "softether" / "server_cert.pem").exists()
        # участник увиден в сессиях хаба
        db.refresh(member)
        assert member.status == "online" and member.rx_bytes == 1500 and member.tx_bytes == 900

        # повторный запуск ничего не меняет
        fake_se.calls.clear()
        sync_wireguard.sync_softether(db)
        assert [c for c in fake_se.calls if c.startswith(MUTATING) or any(m in c for m in MUTATING)] == []

    def test_blocked_member_loses_access(self, db, fake_se):
        net = self._net(db, name="SE-блок", cidr="10.218.0.0/24")
        member, _ = create_member(db, network=net, hostname="se-blocked", admin="test")
        sync_wireguard.sync_softether(db)
        member.status = "blocked"
        db.commit()
        sync_wireguard.sync_softether(db)
        assert fake_se.hubs["CSL_SE_BLOK"]["users"][member.se_username]["access"] is False

    def test_stale_hub_removed(self, db, fake_se):
        net = self._net(db, name="SE-устарел", cidr="10.219.0.0/24")
        sync_wireguard.sync_softether(db)
        assert "CSL_SE_USTAREL" in fake_se.hubs
        for lst in net.listeners:
            if lst.protocol.startswith("softether"):
                lst.enabled = False
        db.commit()
        sync_wireguard.sync_softether(db)
        assert "CSL_SE_USTAREL" not in fake_se.hubs
        assert "CSL_SE_USTAREL" not in fake_se.bridges
        assert fake_se.ipsec["hub"] != "CSL_SE_USTAREL"

    def test_lan_routes_pushed(self, db, fake_se, set_setting):
        set_setting("lan_subnets", "10.254.100.0/24")
        net = self._net(db, name="SE-LAN", cidr="10.217.0.0/24", allow_lan=True)
        sync_wireguard.sync_softether(db)
        assert fake_se.hubs["CSL_SE_LAN"]["dhcp"]["routes"] == \
            "10.254.100.0/255.255.255.0/10.217.0.129"

    def test_vpn_segments(self, db, fake_se):
        net = self._net(db)
        segs = {s.iface: s for s in sync_wireguard.vpn_segments(db)}
        assert f"csl{net.id}" in segs and f"tap_csl{net.id}" in segs
        assert segs[f"tap_csl{net.id}"].cidr == net.cidr
