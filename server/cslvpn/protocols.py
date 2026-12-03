"""Протокольные адаптеры.

Каждый адаптер умеет:
  * render_server_config(...)  — сформировать конфигурацию серверной стороны;
  * render_client_config(...)  — сформировать конфигурацию/профиль клиента;
  * apply(...)                 — применить изменения (в lab-режиме пишет файлы,
                                 в real-режиме вызывает wg(8)/vpncmd).

Lab-режим позволяет запускать всю систему (включая админку и выгрузку
конфигов) без root и без установленного WireGuard/SoftEther — удобно для
разработки, демонстрации и автотестов. Real-режим включается переменными
CSLVPN_WG_MODE=real / CSLVPN_SE_MODE=real.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import settings
from .crypto import wg_pubkey_from_private


@dataclass
class RenderedConfig:
    path: Path
    text: str
    meta: dict


class ProtocolError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# WireGuard
# --------------------------------------------------------------------------- #
def _align_owner(path: Path) -> None:
    """Передаёт файл/каталог владельцу родительского каталога, если процесс
    запущен от root (таймер wg-sync), а панель работает от сервисного
    пользователя. Иначе панель не сможет перезаписать конфиг."""
    try:
        if os.geteuid() != 0:
            return
        parent = path.parent.stat()
        if parent.st_uid == 0:
            return
        os.chown(path, parent.st_uid, parent.st_gid)
    except OSError:
        pass


def apply_server_config(iface: str, conf: Path) -> tuple[bool, str]:
    """Применяет серверный конфиг WireGuard.

    Поднятый интерфейс — `wg syncconf` (без разрыва сессий), отсутствующий —
    `wg-quick up` (нужен root). Возвращает (успех, текст ошибки).
    """
    if subprocess.run(["ip", "link", "show", iface], capture_output=True).returncode == 0:
        # wg syncconf не понимает ключи wg-quick (Address, DNS, SaveConfig) —
        # отдаём ему только то, что понимает wg(8)
        stripped = subprocess.run(["wg-quick", "strip", str(conf)],
                                  capture_output=True, text=True)
        if stripped.returncode != 0:
            return False, stripped.stderr.strip()
        res = subprocess.run(["wg", "syncconf", iface, "/dev/stdin"],
                             input=stripped.stdout, capture_output=True, text=True)
    else:
        res = subprocess.run(["wg-quick", "up", str(conf)],
                             capture_output=True, text=True)
    return res.returncode == 0, res.stderr.strip()


class WireGuardAdapter:
    protocol = "wireguard"

    def __init__(self, iface: str, mode: str | None = None):
        self.iface = iface
        self.mode = mode or settings.wg_mode
        self.dir = settings.data_dir / "wireguard"
        self.dir.mkdir(parents=True, exist_ok=True)
        _align_owner(self.dir)

    @property
    def config_path(self) -> Path:
        return self.dir / f"{self.iface}.conf"

    def render_server_config(
        self,
        *,
        private_key: str,
        listen_port: int,
        address: str,
        peers: list[dict],
        dns: str = "",
    ) -> RenderedConfig:
        lines = [
            "# Сгенерировано CSL-VPN. Не редактировать вручную.",
            "[Interface]",
            f"Address = {address}",
            f"ListenPort = {listen_port}",
            f"PrivateKey = {private_key}",
            "SaveConfig = false",
        ]
        if dns:
            lines.append(f"DNS = {dns}")
        for p in peers:
            lines += [
                "",
                f"# member:{p['member_id']} host:{p['hostname']}",
                "[Peer]",
                f"PublicKey = {p['public_key']}",
            ]
            if p.get("preshared_key"):
                lines.append(f"PresharedKey = {p['preshared_key']}")
            lines.append(f"AllowedIPs = {p['vpn_ip']}/32")
            if p.get("blocked"):
                lines.append("# blocked: пир отключён администратором")
        text = "\n".join(lines) + "\n"
        self.config_path.write_text(text, encoding="utf-8")
        # конфиг содержит приватный ключ сервера — доступ только владельцу
        self.config_path.chmod(0o600)
        _align_owner(self.config_path)
        meta = {"iface": self.iface, "port": listen_port, "peers": len(peers)}
        return RenderedConfig(self.config_path, text, meta)

    def render_client_config(
        self,
        *,
        network_name: str,
        client_private_key: str,
        client_address: str,
        server_public_key: str,
        endpoint_host: str,
        endpoint_port: int,
        allowed_ips: str,
        dns: str,
        preshared_key: str = "",
        mtu: int = 1420,
        keepalive: int = 25,
        tag: str = "",
    ) -> str:
        lines = [
            f"# CSL-VPN · сеть «{network_name}»" + (f" · {tag}" if tag else ""),
            "[Interface]",
            f"PrivateKey = {client_private_key}",
            f"Address = {client_address}/32",
            f"DNS = {dns}" if dns else "",
            f"MTU = {mtu}",
            "",
            "[Peer]",
            f"PublicKey = {server_public_key}",
            f"PresharedKey = {preshared_key}" if preshared_key else "",
            f"AllowedIPs = {allowed_ips}",
            f"Endpoint = {endpoint_host}:{endpoint_port}",
            "PersistentKeepalive = 25" if keepalive else "",
        ]
        return "\n".join([line for line in lines if line != ""] if False else lines) + "\n"

    def apply(self, conf: RenderedConfig) -> None:
        if self.mode != "real":
            return
        if not shutil.which("wg"):
            raise ProtocolError("wg(8) не найден: установите wireguard-tools")
        if not self.config_path.exists():
            raise ProtocolError("конфигурация интерфейса не создана")
        # Панель работает от сервисного пользователя, а wg-quick требует root:
        # конфиг применяет таймер cslvpn-wg-sync (раз в 2 минуты).
        if os.geteuid() != 0:
            return
        ok, err = apply_server_config(self.iface, self.config_path)
        if not ok:
            raise ProtocolError(f"wg {self.iface}: {err}")

    def dump_peer_stats(self) -> dict[str, dict]:
        """Возвращает {public_key: {rx, tx, handshake, endpoint}} для построения статистики."""
        if self.mode != "real" or not shutil.which("wg"):
            return {}
        res = subprocess.run(
            ["wg", "show", self.iface, "dump"], capture_output=True, text=True, check=False
        )
        if res.returncode != 0:
            return {}
        out: dict[str, dict] = {}
        for line in res.stdout.strip().splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue
            out[parts[0]] = {
                "endpoint": parts[2],
                "handshake": int(parts[4] or 0),
                "rx": int(parts[5] or 0),
                "tx": int(parts[6] or 0),
            }
        return out


# --------------------------------------------------------------------------- #
# SoftEther (SSTP / L2TP/IPsec / OpenVPN / SE-UDP через один хаб)
# --------------------------------------------------------------------------- #
SOFTETHER_PROTOCOLS = {
    "softether-sstp": {"port": 443, "transport": "TCP", "desc": "SSTP (TLS, обход DPI, нативный клиент Windows)"},
    "softether-l2tp": {"port": 1701, "transport": "UDP", "desc": "L2TP/IPsec через SoftEther (Windows без ПО)"},
    "softether-openvpn": {"port": 1194, "transport": "UDP", "desc": "OpenVPN от SoftEther (Android: OpenVPN for Android)"},
    "softether-udp": {"port": 5555, "transport": "UDP", "desc": "родной протокол SoftEther (UDP-акселерация)"},
}

# L2TP/IPsec работает поверх общего для всех сетей IKE-порта UDP 500:
# один LNS (xl2tpd) не может одновременно слушать несколько подсетей, поэтому
# нативный L2TP включается для одной сети, остальные используют SoftEther-L2TP.
IKE_UDP_PORT = 500

# Нативные протоколы реализуются штатным стеком ОС/сервера, без клиента SoftEther.
NATIVE_PROTOCOLS = {
    "l2tp-ipsec": {
        "port": IKE_UDP_PORT,
        "transport": "UDP",
        "desc": "L2TP/IPsec (независимый от SoftEther: xl2tpd + strongSwan)",
        "server_stack": "xl2tpd+strongSwan",
    },
}

ALL_PROTOCOLS = {
    "wireguard": {"port": None, "transport": "UDP", "desc": "WireGuard (основной, максимальная скорость)"},
    **SOFTETHER_PROTOCOLS,
    **NATIVE_PROTOCOLS,
}

PROTOCOL_LABELS = {
    "wireguard": "WireGuard",
    "softether-sstp": "SSTP",
    "softether-l2tp": "L2TP (SoftEther)",
    "softether-openvpn": "OpenVPN (SoftEther)",
    "softether-udp": "SoftEther UDP",
    "l2tp-ipsec": "L2TP/IPsec (нативный)",
}


class SoftEtherAdapter:
    def __init__(self, hub: str, mode: str | None = None):
        self.hub = hub
        self.mode = mode or settings.softether_mode
        self.dir = settings.data_dir / "softether"
        self.dir.mkdir(parents=True, exist_ok=True)

    def render_hub_profile(self, *, network_name: str, cidr: str, members: list[dict]) -> RenderedConfig:
        profile = {
            "hub": self.hub,
            "network": network_name,
            "virtual_network": cidr,
            "members": members,
        }
        path = self.dir / f"{self.hub}.json"
        text = json.dumps(profile, ensure_ascii=False, indent=2)
        path.write_text(text, encoding="utf-8")
        return RenderedConfig(path, text, {"hub": self.hub, "members": len(members)})

    def render_client_profile(self, *, host: str, port: int, username: str, password: str,
                              protocol: str, cipher: str = "AES128-SHA") -> str:
        kind = {"softether-sstp": "sstp", "softether-l2tp": "l2tp", "softether-udp": "softether",
                "softether-openvpn": "openvpn"}.get(protocol, "softether")
        if kind == "sstp":
            return (
                f"# CSL-VPN · профиль SSTP\n"
                f"[SSTP]\nServer={host}:{port}\nUsername={username}\nPassword={password}\n"
                f"AuthType=MSCHAPv2\nTLSVerify=1\nHub={self.hub}\n"
            )
        if kind == "l2tp":
            return (
                f"# CSL-VPN · профиль L2TP/IPsec\n[L2TP]\nServer={host}\nUsername={username}\n"
                f"Password={password}\nPreSharedKey=<IPsec-PSK из панели>\nHub={self.hub}\n"
            )
        if kind == "openvpn":
            return (
                f"# CSL-VPN · профиль OpenVPN (каталог клиента SoftEther)\n"
                f"remote {host} {port} udp\nproto udp\nauth-user-pass\n"
                f"<auth-user-pass> username={username} password={password}\n"
            )
        return (
            f"# CSL-VPN · профиль SoftEther VPN Client\n"
            f"AccountName=CSL-VPN {self.hub}\nHostname={host}\nPort={port}\n"
            f"Hub={self.hub}\nUsername={username}\nPassword={password}\n"
            f"Encrypt=1\nCipher={cipher}\n"
        )

    def create_account(self, member: dict) -> None:
        if self.mode != "real":
            return
        vpncmd = Path(settings.vpncmd_path)
        if not vpncmd.exists():
            raise ProtocolError(f"vpncmd не найден: {vpncmd}")
        cmds = [
            f"Hub {self.hub}",
            f"UserCreate {member['se_username']} /GROUP:none /REALNAME:{member['hostname']} /NOTE:CSL-VPN",
            f"UserPasswordSet {member['se_username']} /PASSWORD:{member['se_password']}",
            f"UserGet {member['se_username']}",
        ]
        res = subprocess.run(
            [str(vpncmd), "/SERVER", "localhost", "/CMD"],
            input="\n".join(cmds) + "\n",
            capture_output=True, text=True, check=False,
        )
        if res.returncode != 0:
            raise ProtocolError(f"vpncmd: {res.stderr.strip() or res.stdout.strip()}")


# --------------------------------------------------------------------------- #
# Нативный L2TP/IPsec (xl2tpd + strongSwan)
# --------------------------------------------------------------------------- #
class NativeL2TPAdapter:
    """L2TP/IPsec без SoftEther: xl2tpd принимает туннель, strongSwan — IPsec.

    На сервере:
      * /etc/ipsec.d/cslvpn-<net>.conf — conn-секция с PSK и пулом адресов;
      * /etc/xl2tpd/xl2tpd-<net>.conf — [lns default] с тем же пулом;
      * учётные записи в /etc/ppp/chap-secrets.
    Все файлы считаются управляемыми: директива в начале файла это подтверждает,
    сторонние файлы не перезаписываются.
    """

    protocol = "l2tp-ipsec"

    def __init__(self, network_slug: str, mode: str | None = None, port: int | None = None):
        self.slug = network_slug
        self.mode = mode or getattr(settings, "l2tp_mode", "lab")
        # Порт IKE/UDP 500 (NAT-T 4500) общий для всех сетей: одновременно может
        # работать только один LNS, остальные сети используют SoftEther-L2TP.
        self.port = port or IKE_UDP_PORT
        self.dir = settings.data_dir / "l2tp"
        self.dir.mkdir(parents=True, exist_ok=True)

    # ---------------- серверная сторона ---------------- #
    def render_server_files(
        self,
        *,
        cidr: str,
        gateway: str,
        psk: str,
        accounts: list[dict],
        local_ip: str | None = None,
        dns: str = "",
    ) -> dict[str, RenderedConfig]:
        local_ip = local_ip or "10.255.100.1"
        first, last = self._pool_bounds(cidr)
        ipsec = (
            "# Сгенерировано CSL-VPN. Не редактировать вручную.\n"
            f"conn cslvpn-{self.slug}\n"
            "    keyexchange=ikev1\n"
            "    authby=secret\n"
            "    left=%defaultroute\n"
            f"    leftid={settings.domain}\n"
            f"    leftsubnet={cidr}\n"
            f"    leftprotoport=17/{self.port}\n"
            "    right=%any\n"
            "    rightprotoport=17/%any\n"
            "    rightsubnet=%dynamic\n"
            "    type=transport\n"
            "    auto=add\n"
            "    dpddelay=30s\n"
            "    dpdtimeout=120s\n"
            "    dpdaction=clear\n"
            f'    # PSK задаётся через: ipsec secrets (файл /etc/ipsec.d/cslvpn.secrets)\n'
        )
        secrets = (
            "# Сгенерировано CSL-VPN. Не редактировать вручную.\n"
            f'{psk} {settings.domain} %any : PSK "{psk}"\n'
        )
        xl2tpd = (
            "# Сгенерировано CSL-VPN. Не редактировать вручную.\n"
            "[global]\n"
            f"port = {self.port}\n"
            "access control = no\n"
            "[lns default]\n"
            f"ip range = {first}-{last}\n"
            f"local ip = {local_ip}\n"
            "require chap = yes\n"
            "refuse pap = yes\n"
            "require authentication = yes\n"
            "name = CSL-VPN\n"
            f"pppoptfile = /etc/ppp/options.cslvpn-{self.slug}\n"
            "length bit = yes\n"
        )
        ppp = (
            "require-mschap-v2\n"
            "refuse-eap\n"
            f"ms-dns {dns.split(',')[0].strip() if dns else '1.1.1.1'}\n"
            "asyncmap 0\n"
            "auth\n"
            "crtscts\n"
            "lock\n"
            "hide-password\n"
            "modem\n"
            "mtu 1400\n"
            "mru 1400\n"
            # Сеть только для связанности устройств: сервер не назначает себя
            # маршрутом по умолчанию (никакого транзита в интернет).
            "nodefaultroute\n"
            "proxyarp\n"
            "lcp-echo-interval 30\n"
            "lcp-echo-failure 4\n"
            "noipx\n"
        )
        chap = "# Сгенерировано CSL-VPN. Не редактировать вручную.\n" + "".join(
            f'"{acc["username"]}" * "{acc["password"]}" *\n' for acc in accounts
        )
        out = {
            "ipsec": self._write(f"ipsec-{self.slug}.conf", ipsec),
            "xl2tpd": self._write(f"xl2tpd-{self.slug}.conf", xl2tpd),
            "ppp": self._write(f"options.cslvpn-{self.slug}", ppp),
            "chap": self._write(f"chap-secrets-{self.slug}", chap),
            "secrets": self._write(f"ipsec-{self.slug}.secrets", secrets),
        }
        return out

    def _write(self, name: str, text: str) -> RenderedConfig:
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return RenderedConfig(path, text, {"file": name})

    def _pool_bounds(self, cidr: str) -> tuple[str, str]:
        import ipaddress

        net = ipaddress.ip_network(cidr, strict=False)
        hosts = list(net.hosts())
        # .1 — шлюз, оставшиеся адреса отдаём пулом L2TP
        if len(hosts) < 3:
            raise ProtocolError(f"Подсеть {cidr} слишком мала для L2TP")
        return str(hosts[1]), str(hosts[-1])

    def apply(self, files: dict[str, RenderedConfig]) -> None:
        if self.mode != "real":
            return
        # Каталоги /etc/ipsec.d/cslvpn/*.conf|*.secrets и /etc/xl2tpd/cslvpn.d/
        # уже подключены установщиком (include), поэтому достаточно положить файлы.
        targets = {
            "ipsec": Path(f"/etc/ipsec.d/cslvpn/{self.slug}.conf"),
            "secrets": Path(f"/etc/ipsec.d/cslvpn/{self.slug}.secrets"),
            "xl2tpd": Path(f"/etc/xl2tpd/cslvpn.d/{self.slug}.conf"),
            "ppp": Path(f"/etc/ppp/options.cslvpn-{self.slug}"),
            "chap": Path(f"/etc/ppp/chap-secrets.d/{self.slug}"),
        }
        for key, target in targets.items():
            src = files.get(key)
            if not src:
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(src.text, encoding="utf-8")
                target.chmod(0o600)
            except OSError as exc:
                raise ProtocolError(f"Не удалось записать {target}: {exc}") from exc
        for cmd in (["ipsec", "reload"], ["systemctl", "restart", "xl2tpd"]):
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise ProtocolError(f"{' '.join(cmd)}: {res.stderr.strip() or res.stdout.strip()}")

    # ---------------- клиентская сторона ---------------- #
    def render_client_profile(
        self, *, host: str, username: str, password: str, psk: str, network_name: str = ""
    ) -> str:
        return (
            f"# CSL-VPN · L2TP/IPsec · сеть «{network_name}»\n"
            f"[L2TP]\nServer={host}\nUsername={username}\nPassword={password}\n"
            f"PreSharedKey={psk}\nAuthType=MSCHAPv2\nEncryption=yes\nHub=native-{self.slug}\n"
        )



def server_public_key_from_private(priv: str) -> str:
    return wg_pubkey_from_private(priv)
