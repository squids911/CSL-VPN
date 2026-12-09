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

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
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


def _write_if_changed(path: Path, text: str, mode: int = 0o600) -> bool:
    """Пишет файл, только если содержимое изменилось. Возвращает True при записи."""
    try:
        if path.exists() and path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    _align_owner(path)
    return True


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
    "softether-sstp": {
        "port": settings.sstp_port,
        "transport": "TCP",
        "desc": "SSTP (TLS, обход DPI, нативный клиент Windows)",
    },
    "softether-l2tp": {
        # Внешние порты — UDP 500/4500 (IKE/IPsec); 1701 — порт L2TP внутри туннеля.
        "port": 1701,
        "transport": "UDP",
        "ports": "UDP 500/4500 (IPsec)",
        "desc": "L2TP/IPsec через SoftEther (Windows без ПО)",
    },
    "softether-openvpn": {"port": 1194, "transport": "UDP", "desc": "OpenVPN от SoftEther (Android: OpenVPN for Android)"},
    "softether-udp": {"port": 5555, "transport": "UDP", "desc": "родной протокол SoftEther (UDP-акселерация)"},
}

# L2TP/IPsec работает поверх общего для всех сетей IKE-порта UDP 500/4500, поэтому
# на узле активен ровно один стек L2TP (CSLVPN_L2TP_STACK):
#   softether — встроенная функция SoftEther, обслуживает любое число сетей
#               (хаб выбирается суффиксом логина user@hub);
#   native    — xl2tpd + strongSwan, один LNS на одну сеть.
IKE_UDP_PORT = 500

# Нативные протоколы реализуются штатным стеком ОС/сервера, без клиента SoftEther.
NATIVE_PROTOCOLS = {
    "l2tp-ipsec": {
        "port": IKE_UDP_PORT,
        "transport": "UDP",
        "ports": "UDP 500/4500",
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


# --------------------------------------------------------------------------- #
# vpncmd: управление SoftEther VPN Server
# --------------------------------------------------------------------------- #
# Код возврата vpncmd не всегда отражает сбой отдельной команды, поэтому
# проверяем и текст вывода.
_VPNCMD_ERRORS = (
    "Error occurred.",
    "Command not found",
    "is invalid",
    "Invalid parameter",
    "It is not possible to specify this parameter",
)


def _vpncmd_error(out: str) -> str:
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    for i, ln in enumerate(lines):
        if any(marker in ln for marker in _VPNCMD_ERRORS):
            # после «Error occurred. (Error code: N)» идёт строка с причиной
            if "Error occurred." in ln and i + 1 < len(lines):
                return f"{ln} {lines[i + 1]}"
            return ln
    return ""


def _vpncmd(*cmds: str, timeout: int = 30, cwd: str | Path | None = None) -> str:
    """Выполняет команды vpncmd и возвращает его вывод.

    Команды подаются на stdin; после каждой — две пустые строки, чтобы
    интерактивный запрос (например, пароль нового хаба) не съел следующую
    команду. Часть команд (HubCreate) забирает весь stdin, поэтому
    изменяющие команды вызываются по одной.
    """
    vpncmd = Path(settings.vpncmd_path)
    if not vpncmd.exists():
        raise ProtocolError(f"vpncmd не найден: {vpncmd}")
    args = [str(vpncmd), "/SERVER", "localhost"]
    if settings.softether_password:
        args.append(f"/PASSWORD:{settings.softether_password}")
    args.append("/CMD")
    payload = "".join(f"{cmd}\n\n\n" for cmd in cmds)
    try:
        res = subprocess.run(args, input=payload, capture_output=True, text=True,
                             check=False, timeout=timeout,
                             cwd=str(cwd) if cwd is not None else None)
    except subprocess.TimeoutExpired as exc:
        raise ProtocolError(f"vpncmd: нет ответа за {timeout} с ({cmds[0]})") from exc
    out = (res.stdout or "") + (res.stderr or "")
    bad = _vpncmd_error(out)
    if res.returncode != 0 or bad:
        raise ProtocolError(f"vpncmd: {bad or f'код возврата {res.returncode}'} ({cmds[0]})")
    return out


def _vpncmd_rows(out: str) -> list[dict[str, str]]:
    """Разбирает блоки «Item|Value» (HubList, UserList, *Get) в список словарей.

    Записи отделяются друг от друга строкой-разделителем «----+----» (или
    повторным заголовком «Item|Value»): без этого несколько хабов слились бы
    в один словарь.
    """
    rows: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in out.splitlines():
        if set(line) <= {"-", "+", "|", " "}:  # разделитель записей «----+----»
            if cur:
                rows.append(cur)
            cur = {}
            continue
        if "|" not in line:
            continue
        key, _, val = line.partition("|")
        key, val = key.strip(), val.strip()
        if key == "Item" and val == "Value":
            if cur:
                rows.append(cur)
            cur = {}
        elif key:
            cur[key] = val
    if cur:
        rows.append(cur)
    return rows


def _row_key(key: str) -> str:
    """Ключ строки вывода vpncmd без регистра и разделителей.

    Подписи строк у разных версий vpncmd отличаются регистром и пробелами
    («Start Distribution Address Band» / «Start/End Distribution Address Band»),
    поэтому сравниваем по нормализованному виду.
    """
    return re.sub(r"[^a-z0-9]+", "", key.lower())


def _row_get(row: dict[str, str], key: str, default: str = "") -> str:
    want = _row_key(key)
    for k, v in row.items():
        if _row_key(k) == want:
            return v
    return default


def _vpncmd_table(out: str) -> list[dict[str, str]]:
    """Разбирает табличный вывод vpncmd (BridgeList и т. п.).

    Заголовок — строка перед разделителем «---+---», дальше идут строки данных
    до первой строки без «|».
    """
    lines = out.splitlines()
    for i, line in enumerate(lines):
        # строка-разделитель состоит только из «-», «+», «|» и пробелов
        if i == 0 or "-" not in line or set(line) - {"-", "+", "|", " "}:
            continue
        if "|" not in lines[i - 1]:
            continue
        header = [c.strip() for c in lines[i - 1].split("|")]
        if len(header) < 2 or not all(header):
            continue
        rows: list[dict[str, str]] = []
        for row in lines[i + 1:]:
            if "|" not in row:
                break
            cells = [c.strip() for c in row.split("|")]
            if len(cells) != len(header):
                break
            rows.append(dict(zip(header, cells)))
        return rows
    return []


def _vpncmd_ports(out: str) -> set[int]:
    """TCP-порты из вывода ListenerList."""
    return {int(m.group(1)) for m in re.finditer(r"^TCP\s+(\d+)\s*\|", out, re.M)}


def se_list_listeners() -> set[int]:
    return _vpncmd_ports(_vpncmd("ListenerList"))


def se_ensure_listener(port: int) -> bool:
    """Создаёт TCP-листенер SoftEther, если его ещё нет. True — если создан."""
    if port in se_list_listeners():
        return False
    _vpncmd(f"ListenerCreate {port}")
    return True


def se_delete_listener(port: int) -> bool:
    """Удаляет TCP-листенер SoftEther. True — если удалён."""
    if port not in se_list_listeners():
        return False
    _vpncmd(f"ListenerDelete {port}")
    return True


def se_list_bridges() -> list[dict[str, str]]:
    """Локальные мосты: [{Virtual Hub Name, Network Adapter or Tap Device Name, Status}]."""
    return _vpncmd_table(_vpncmd("BridgeList"))


def se_ipsec_state() -> dict[str, str]:
    rows = _vpncmd_rows(_vpncmd("IPsecGet"))
    return rows[0] if rows else {}


# Допустимые символы PSK: значение передаётся параметром vpncmd, поэтому без
# пробелов, слэшей и кавычек. Длина — от 8 (минимум, который принимает
# SoftEther) до 32. Документация SoftEther рекомендует не длиннее 9 символов
# (старые Android); установщик генерирует именно 9.
PSK_RE = re.compile(r"[A-Za-z0-9._-]{8,32}")


def se_configure_ipsec(*, enabled: bool, psk: str, default_hub: str) -> bool:
    """Включает/выключает L2TP/IPsec в SoftEther. True — если настройка менялась.

    Параметры /PSK и /DEFAULTHUB обязательны: без них vpncmd задаёт вопросы
    и ждёт ответа на stdin. «Сырой» L2TP без IPsec (UDP 1701) не включается:
    он не шифрует трафик.
    """
    if enabled and not PSK_RE.fullmatch(psk):
        raise ProtocolError(
            "IPsec PSK должен содержать 8–32 символа (латиница, цифры, . _ -). "
            "Задайте CSLVPN_L2TP_PSK в /etc/cslvpn/server.env"
        )
    cur = se_ipsec_state()
    want = "Yes" if enabled else "No"
    if _row_get(cur, "L2TP over IPsec Server Function Enabled").lower() == want.lower() and (
        not enabled
        or (_row_get(cur, "IPsec Pre-Shared Key String") == psk
            and _row_get(cur, "Name of Default Virtual Hub") == default_hub)
    ):
        return False
    _vpncmd(
        f"IPsecEnable /L2TP:{'yes' if enabled else 'no'} /L2TPRAW:no /ETHERIP:no "
        f"/PSK:{psk} /DEFAULTHUB:{default_hub}"
    )
    return True


def se_install_certificate(cert: Path, key: Path) -> None:
    """Загружает TLS-сертификат и ключ в SoftEther (нужны для SSTP и OpenVPN)."""
    _vpncmd(f"ServerCertSet /LOADCERT:{cert} /LOADKEY:{key}")


def cert_key_pair_ok(cert: Path, key: Path) -> tuple[bool, str]:
    """Проверяет пару «сертификат + ключ» до загрузки в SoftEther.

    SoftEther загружает пару через OpenSSL и принимает ключи RSA и ECDSA
    (проверено на сертификате Let's Encrypt P-384). Прочие типы ключей и
    заведомо битые файлы отсеиваем сами: понятная ошибка в журнале вместо
    риска оставить TLS-листенеры (SSTP, OpenVPN) без рабочего сертификата.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    try:
        cert_obj = x509.load_pem_x509_certificate(Path(cert).read_bytes())
        key_obj = serialization.load_pem_private_key(Path(key).read_bytes(), password=None)
    except Exception as exc:  # noqa: BLE001 — любой разбор PEM может упасть
        return False, f"файлы не читаются как PEM: {exc}"
    if not isinstance(key_obj, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        return False, "поддерживаются только ключи RSA и ECDSA"
    if cert_obj.public_key().public_numbers() != key_obj.public_key().public_numbers():
        return False, "ключ не соответствует сертификату"
    now = datetime.now(timezone.utc)
    if cert_obj.not_valid_before_utc > now or cert_obj.not_valid_after_utc < now:
        return False, "срок действия сертификата истёк или ещё не начался"
    return True, ""


_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def se_server_cert(path: Path) -> str:
    """Сохраняет текущий TLS-сертификат сервера (PEM) в файл и возвращает его.

    vpncmd запрашивает имя файла интерактивно («Save X.509 certificate to file
    name:»), поэтому имя передаётся позиционным аргументом команды. Аргумент,
    начинающийся с «/», vpncmd считает параметром и отклоняет, поэтому пишем
    относительное имя, запуская vpncmd в каталоге файла. В файле оставляем только
    блок PEM-сертификата.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw_name = path.name + ".raw"
    raw = path.parent / raw_name
    raw.unlink(missing_ok=True)
    _vpncmd(f"ServerCertGet {raw_name}", cwd=path.parent)
    try:
        text = raw.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ProtocolError(f"ServerCertGet не создал {raw}: {exc}") from exc
    finally:
        raw.unlink(missing_ok=True)
    m = _CERT_RE.search(text)
    if not m:
        raise ProtocolError("ServerCertGet: в ответе нет PEM-сертификата")
    pem = m.group(0)
    path.write_text(pem + "\n", encoding="utf-8")
    path.chmod(0o644)
    return pem


def _is_self_signed(pem: str) -> bool:
    try:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
        return cert.issuer == cert.subject
    except Exception:  # noqa: BLE001 — без разбора считаем самоподписанным
        return True


def _se_token(text: str) -> str:
    """Значение, безопасное для параметра vpncmd: без пробелов и слэшей."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text or "")[:64] or "none"


def _secret_digest(value: str) -> str:
    """HMAC секрета: по нему reconciler понимает, что пароль изменился."""
    return hmac.new(settings.secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()


def _norm(value: str) -> str:
    return re.sub(r"\s+", "", value or "")


def _routes(value: str) -> set[str]:
    """Набор маршрутов «сеть/маска/шлюз» без учёта пробелов и порядка."""
    return {_norm(part) for part in (value or "").split(",") if _norm(part)}


class SoftEtherAdapter:
    """SoftEther VPN Server: SSTP / L2TP/IPsec / OpenVPN / SoftEther UDP через хаб.

    Панель (сервисный пользователь) только формирует профиль хаба. Хабы,
    пользователей, SecureNAT и листенеры приводит в соответствие с БД
    reconciler (cslvpn-wg-sync, от root) — методами ниже.
    """

    def __init__(self, hub: str, mode: str | None = None):
        self.hub = hub
        self.mode = mode or settings.softether_mode
        self.dir = settings.data_dir / "softether"
        self.dir.mkdir(parents=True, exist_ok=True)
        _align_owner(self.dir)

    @property
    def state_path(self) -> Path:
        return self.dir / f"{self.hub}.state.json"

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
        _align_owner(path)
        return RenderedConfig(path, text, {"hub": self.hub, "members": len(members)})

    # ---------------- reconciler: хаб и его сеть ---------------- #
    def _row(self, cmd: str) -> dict[str, str]:
        rows = _vpncmd_rows(_vpncmd(f"Hub {self.hub}", cmd))
        return rows[0] if rows else {}

    def list_hubs(self) -> list[str]:
        return [r["Virtual Hub Name"] for r in _vpncmd_rows(_vpncmd("HubList"))
                if r.get("Virtual Hub Name")]

    def ensure_hub(self) -> bool:
        """Создаёт хаб, если его нет. True — если создан."""
        if self.hub in self.list_hubs():
            return False
        _vpncmd(f"HubCreate {self.hub}")  # пароль хаба — пустой
        return True

    def sync_hub_network(self, *, ip: str, mask: str, pool_start: str, pool_end: str,
                         gateway: str, dns: list[str], push_routes: list[str], nat: bool) -> bool:
        """Настраивает SecureNAT хаба: виртуальный хост, DHCP и NAT.

        True — если что-то менялось. Меняется только то, что отличается от
        текущих настроек, поэтому повторный вызов ничего не трогает.
        """
        changed = False
        if not self._secure_nat_running():
            # SecureNAT выключен: без него не работают ни DHCP, ни виртуальный хост
            self._row("SecureNatEnable")
            changed = True
        host = self._row("SecureNatHostGet")
        if _row_get(host, "IP Address") != ip or _row_get(host, "Subnet Mask") != mask:
            self._row(f"SecureNatHostSet /MAC:none /IP:{ip} /MASK:{mask}")
            changed = True
        dhcp = self._row("DhcpGet")
        want = {
            "Start Distribution Address Band": pool_start,
            "End Distribution Address Band": pool_end,
            "Subnet Mask": mask,
            "Default Gateway Address": gateway or "None",
            "DNS Server Address 1": dns[0] if dns else "None",
            "DNS Server Address 2": dns[1] if len(dns) > 1 else "None",
        }
        if (any(_norm(_row_get(dhcp, k)).lower() != _norm(v).lower() for k, v in want.items())
                or _routes(_row_get(dhcp, "Static Routing Table to Push")) != _routes(",".join(push_routes))):
            routes = ",".join(push_routes) if push_routes else "none"
            cmd = (f"DhcpSet /START:{pool_start} /END:{pool_end} /MASK:{mask} /EXPIRE:7200 "
                   f"/GW:{gateway or 'none'} /DNS:{dns[0] if dns else 'none'} "
                   f"/DNS2:{dns[1] if len(dns) > 1 else 'none'} /DOMAIN:none /LOG:yes "
                   f'/PUSHROUTE:"{routes}"')
            self._row(cmd)
            changed = True
        if _row_get(dhcp, "Use Virtual DHCP Function").lower() != "yes":
            self._row("DhcpEnable")
            changed = True
        if (_row_get(self._row("NatGet"), "Use Virtual NAT Function").lower() == "yes") != nat:
            self._row("NatEnable" if nat else "NatDisable")
            changed = True
        return changed

    def _secure_nat_running(self) -> bool:
        """Работает ли SecureNAT в хабе (есть ли сессия виртуального хоста).

        SecureNatHostGet и SecureNatStatus отвечают и при выключенном SecureNAT
        (отдают сохранённые настройки), поэтому ориентируемся на сессию
        SID-SECURENAT-* в списке сессий хаба.
        """
        rows = _vpncmd_rows(_vpncmd(f"Hub {self.hub}", "SessionList"))
        return any(
            _row_get(r, "User Name").lower() == "securenat"
            or _row_get(r, "Session Name").upper().startswith("SID-SECURENAT")
            for r in rows
        )

    # ---------------- reconciler: мост хаба на TAP ---------------- #
    @staticmethod
    def tap_name(device: str) -> str:
        """Имя TAP-интерфейса, который SoftEther создаёт для моста."""
        return f"tap_{device.lower()}"[:15]

    def ensure_bridge(self, device: str) -> bool:
        """Мост хаба на TAP-устройство. True — если мост создавался."""
        for row in se_list_bridges():
            if _row_get(row, "Virtual Hub Name") != self.hub:
                continue
            current = _row_get(row, "Network Adapter or Tap Device Name")
            if current == device:
                return False
            if current:
                _vpncmd(f"BridgeDelete {self.hub} /DEVICE:{current}")
        _vpncmd(f"BridgeCreate {self.hub} /DEVICE:{device} /TAP:yes")
        return True

    def delete_bridge(self) -> bool:
        """Удаляет мосты хаба. True — если что-то удалено."""
        deleted = False
        for row in se_list_bridges():
            if _row_get(row, "Virtual Hub Name") != self.hub:
                continue
            device = _row_get(row, "Network Adapter or Tap Device Name")
            if device:
                _vpncmd(f"BridgeDelete {self.hub} /DEVICE:{device}")
                deleted = True
        return deleted

    def ensure_tap_address(self, device: str, address: str) -> bool:
        """Поднимает TAP-интерфейс моста и назначает ему адрес шлюза.

        True — если адрес менялся. SoftEther создаёт TAP без адреса (и заново
        после перезапуска службы), поэтому адрес назначает reconciler.
        """
        iface = self.tap_name(device)
        res = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface],
                             capture_output=True, text=True)
        for _ in range(20):  # SoftEther создаёт TAP-устройство не мгновенно
            if res.returncode == 0:
                break
            time.sleep(0.5)
            res = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface],
                                 capture_output=True, text=True)
        if res.returncode != 0:
            raise ProtocolError(f"TAP-интерфейс {iface} не найден: {res.stderr.strip()}")
        current = {m.group(1) for m in re.finditer(r"\binet\s+(\S+)", res.stdout)}
        changed = address not in current
        if changed:
            for old in sorted(current):
                subprocess.run(["ip", "addr", "del", old, "dev", iface], capture_output=True, text=True)
            res = subprocess.run(["ip", "addr", "add", address, "dev", iface],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                raise ProtocolError(f"не удалось назначить {address} на {iface}: {res.stderr.strip()}")
        res = subprocess.run(["ip", "link", "set", iface, "up"], capture_output=True, text=True)
        if res.returncode != 0:
            raise ProtocolError(f"не удалось поднять {iface}: {res.stderr.strip()}")
        return changed

    # ---------------- reconciler: сессии и статистика ---------------- #
    def list_sessions(self) -> set[str]:
        """Имена пользователей с активными сессиями в хабе."""
        rows = _vpncmd_rows(_vpncmd(f"Hub {self.hub}", "SessionList"))
        names = {_row_get(r, "User Name") for r in rows}
        return {n for n in names if n and n not in {"SecureNAT", "Local Bridge"}}

    def user_stats(self, username: str) -> dict | None:
        """Счётчики трафика пользователя (входящий/исходящий, байт)."""
        if not re.fullmatch(r"[A-Za-z0-9._-]+", username):
            return None
        try:
            rows = _vpncmd_rows(_vpncmd(f"Hub {self.hub}", f"UserGet {username}"))
        except ProtocolError:
            return None
        if not rows:
            return None

        def num(key: str) -> int:
            m = re.search(r"\d+", _row_get(rows[0], key))
            return int(m.group(0)) if m else 0

        return {
            "rx": num("Incoming Unicast Total Size") + num("Incoming Broadcast Total Size"),
            "tx": num("Outgoing Unicast Total Size") + num("Outgoing Broadcast Total Size"),
        }

    # ---------------- reconciler: пользователи ---------------- #
    def list_users(self) -> dict[str, str]:
        """Пользователи хаба: {имя: описание}."""
        out = _vpncmd(f"Hub {self.hub}", "UserList")
        return {r["User Name"]: r.get("Description", "")
                for r in _vpncmd_rows(out) if r.get("User Name")}

    def sync_users(self, members: list[dict], state: dict) -> bool:
        """Приводит пользователей хаба в соответствие с участниками сети.

        members: [{"username", "password", "hostname", "blocked"}].
        state: словарь состояния (что уже применено) — обновляется на месте.
        Пароль задаётся только при создании или смене (сравниваем HMAC),
        доступ — только при блокировке/разблокировке. Чужие пользователи
        (с описанием не CSL-VPN) не удаляются.
        """
        applied = state.setdefault("users", {})
        existing = self.list_users()
        wanted = {m["username"] for m in members}
        changed = False
        for m in members:
            name = m["username"]
            password = m.get("password") or ""
            if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
                raise ProtocolError(f"Недопустимое имя пользователя SoftEther: {name!r}")
            if not re.fullmatch(r"[A-Za-z0-9._-]+", password):
                raise ProtocolError(
                    f"Пароль {name} содержит символы, которые vpncmd не принимает в параметре"
                )
            st = applied.get(name, {})
            digest = _secret_digest(password)
            if name not in existing:
                self._row(f"UserCreate {name} /GROUP:none "
                          f"/REALNAME:{_se_token(m.get('hostname', ''))} /NOTE:CSL-VPN")
                st = {}
                changed = True
            if st.get("password") != digest:
                self._row(f"UserPasswordSet {name} /PASSWORD:{password}")
                st["password"] = digest
                changed = True
            access = not m.get("blocked")
            if st.get("access") != access:
                self._row(f"UserPolicySet {name} /NAME:Access /VALUE:{'yes' if access else 'no'}")
                st["access"] = access
                changed = True
            applied[name] = st
        for name in sorted(set(existing) - wanted):
            if existing[name] != "CSL-VPN":
                continue
            self._row(f"UserDelete {name}")
            applied.pop(name, None)
            changed = True
        return changed

    def load_state(self) -> dict:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def save_state(self, state: dict) -> None:
        self.state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        self.state_path.chmod(0o600)
        _align_owner(self.state_path)

    # ---------------- клиентская сторона ---------------- #
    def server_cert_pem(self) -> str:
        """Сертификат сервера (PEM) — его reconciler сохраняет из ServerCertGet."""
        try:
            return (self.dir / "server_cert.pem").read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def render_client_profile(self, *, host: str, port: int, username: str, password: str,
                              protocol: str, psk: str = "", cipher: str = "AES128-SHA") -> str:
        kind = {"softether-sstp": "sstp", "softether-l2tp": "l2tp", "softether-udp": "softether",
                "softether-openvpn": "openvpn"}.get(protocol, "softether")
        # Системные клиенты Windows (SSTP, L2TP) не умеют указывать хаб отдельным
        # полем — SoftEther берёт его из суффикса логина: user@hub.
        login = f"{username}@{self.hub}"
        if kind == "sstp":
            return (
                f"# CSL-VPN · профиль SSTP\n"
                f"# Системный клиент Windows: сервер {host}:{port}, логин {login}\n"
                f"[SSTP]\nServer={host}:{port}\nUsername={username}\nPassword={password}\n"
                f"AuthType=MSCHAPv2\nTLSVerify=1\nHub={self.hub}\n"
            )
        if kind == "l2tp":
            return (
                f"# CSL-VPN · профиль L2TP/IPsec (SoftEther)\n"
                f"# Тип VPN: L2TP/IPsec с общим ключом; порты UDP 500/4500\n"
                f"# Логин для системного клиента Windows: {login}\n"
                f"[L2TP]\nServer={host}\nUsername={login}\nPassword={password}\n"
                f"PreSharedKey={psk}\nAuthType=MSCHAPv2\nHub={self.hub}\n"
            )
        if kind == "openvpn":
            return self._openvpn_profile(host=host, port=port, login=login,
                                         username=username, password=password)
        # Preserve old key/value readers: certificate lines are comments. The
        # service requires this exact server leaf before enabling verification;
        # no certificate means the new client must fail closed, not use TOFU.
        cert = self.server_cert_pem()
        cert_lines = "".join(f"# CSL-Server-Cert: {line}\n" for line in cert.splitlines()) if len(cert) <= 12000 else ""
        return (
            f"# CSL-VPN · профиль SoftEther VPN Client\n"
            f"AccountName=CSL-VPN {self.hub}\nHostname={host}\nPort={port}\n"
            f"Hub={self.hub}\nUsername={username}\nPassword={password}\n"
            f"Encrypt=1\nCipher={cipher}\n" + cert_lines
        )

    def _openvpn_profile(self, *, host: str, port: int, login: str,
                         username: str, password: str) -> str:
        """Inline-профиль OpenVPN для «OpenVPN for Android» и настольного клиента.

        Без блока <ca> клиент OpenVPN отказывается подключаться, поэтому сюда
        встраивается сертификат сервера (его сохраняет reconciler). Логин и
        пароль — в блоке <auth-user-pass>: первая строка логин, вторая пароль.
        """
        cert = self.server_cert_pem()
        lines = [
            f"# CSL-VPN · профиль OpenVPN (SoftEther) · логин {login}",
            "client",
            "dev tun",
            "proto udp",
            f"remote {host} {port}",
            "nobind",
            "persist-key",
            "persist-tun",
            "resolv-retry infinite",
            "auth-user-pass",
            "cipher AES-128-CBC",
            "auth SHA1",
        ]
        if cert:
            lines += ["<ca>", cert, "</ca>"]
            if not _is_self_signed(cert):
                lines.append("remote-cert-tls server")
            else:
                lines.append("# самоподписанный сертификат: проверка только по CA")
        else:
            lines.append("# ВНИМАНИЕ: сертификат сервера неизвестен — добавьте блок <ca> вручную")
        lines += [
            "<auth-user-pass>",
            login,
            password,
            "</auth-user-pass>",
            f"Username={username}",
            f"Password={password}",
            f"Hub={self.hub}",
        ]
        return "\n".join(lines) + "\n"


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
            # Windows предлагает DH2/DH14 и 3DES или AES-CBC со SHA-1/SHA-2.
            # strongSwan 6 по умолчанию эти наборы не предлагает, поэтому
            # перечисляем явно, иначе Windows получит NO_PROPOSAL_CHOSEN (789).
            "    ike=aes256-sha256-modp2048,aes128-sha1-modp1024,3des-sha1-modp1024\n"
            "    esp=aes256-sha256,aes128-sha1,3des-sha1\n"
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
        # На Ubuntu >= 24.04 пакет strongswan ставит swanctl-вариант: команды
        # `ipsec` нет, /etc/ipsec.conf не читается. Для L2TP нужен legacy-стек
        # (strongswan-starter), он ставится из того же репозитория.
        if not shutil.which("ipsec"):
            raise ProtocolError(
                "нет команды ipsec: установлен strongswan-swanctl вместо strongswan-starter. "
                "Выполните: apt-get install -y strongswan-starter && systemctl restart strongswan-starter"
            )
        # xl2tpd не умеет include: мастер-файл собирается из фрагментов сетей.
        # Без секции [lns default] xl2tpd слушает 1701, но не принимает туннели.
        self._assemble_xl2tpd(files.get("xl2tpd"))
        for cmd in (["ipsec", "reload"], ["systemctl", "restart", "xl2tpd"]):
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise ProtocolError(f"{' '.join(cmd)}: {res.stderr.strip() or res.stdout.strip()}")

    # ---------------- клиентская сторона ---------------- #
    def _assemble_xl2tpd(self, fragment: "RenderedConfig | None") -> None:
        """Собирает /etc/xl2tpd/xl2tpd.conf: [global] + [lns default] из фрагмента сети.

        xl2tpd не поддерживает include, поэтому мастер-файл приходится собирать.
        На узле допустим один LNS: [global] берём наш, [lns default] — из фрагмента.
        """
        src = Path(f"/etc/xl2tpd/cslvpn.d/{self.slug}.conf")
        if fragment is None or not src.exists():
            return
        kept: list[str] = []
        in_global = False
        for line in src.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("[global]"):
                in_global = True
                continue
            if in_global:
                if not stripped.startswith("["):
                    continue
                in_global = False
            if stripped.startswith("# Сгенерировано") or stripped.startswith("; "):
                continue
            kept.append(line)
        body = "\n".join(kept).strip()
        main = (
            "; # cslvpn managed — файл пересобирается CSL-VPN, правки вручную будут потеряны\n"
            "[global]\n"
            "port = 1701\n"
            "access control = no\n"
            + (body + "\n" if body else "")
        )
        target = Path("/etc/xl2tpd/xl2tpd.conf")
        try:
            target.write_text(main, encoding="utf-8")
            target.chmod(0o600)
        except OSError as exc:
            raise ProtocolError(f"Не удалось записать {target}: {exc}") from exc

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
