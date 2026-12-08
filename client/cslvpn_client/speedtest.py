"""Тест скорости: до сервера и до другого клиента сети.

Сервер: панель внутри туннеля отдаёт/принимает поток байт
(`/api/v1/speedtest/down|up`) — замер идёт по адресу шлюза сети, без выхода
в интернет.

Участник сети: пока клиент подключён, он слушает TCP-порт на своём VPN-адресе
и отвечает на три команды:

    CSLST/1 PING            → PONG
    CSLST/1 DOWN <bytes>    → DATA <bytes> + <bytes> байт
    CSLST/1 UP <bytes>      → READY, затем OK <bytes> <seconds>

Слушатель привязан к VPN-адресу, а на Windows дополнительно создаётся правило
брандмауэра только для интерфейса туннеля и подсети сети.
"""
from __future__ import annotations

import os
import re
import socket
import socketserver
import subprocess
import threading
import time
from dataclasses import dataclass, field

from .api import ApiError, ServerApi
from .settings import is_windows
from .tunnel import adapter_exists, dry_run, hidden_subprocess_kwargs

DEFAULT_PORT = int(os.getenv("CSLVPN_SPEEDTEST_PORT", "49877"))
MAGIC = "CSLST/1"
MAX_BYTES = 64 * 1024 * 1024
CHUNK = 64 * 1024
_PING_RE = re.compile(r"(?:time|время)[=<]\s*([\d.,]+)\s*(?:ms|мс)", re.IGNORECASE)


@dataclass
class SpeedTestResult:
    target: str = ""
    ping_ms: float | None = None
    jitter_ms: float | None = None
    download_mbps: float | None = None
    upload_mbps: float | None = None
    bytes_down: int = 0
    bytes_up: int = 0
    seconds: float = 0.0
    error: str = ""
    detail: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.error


def _mbps(size: int, seconds: float) -> float | None:
    if seconds <= 0 or size <= 0:
        return None
    return round(size * 8 / seconds / 1_000_000, 2)


def _avg_jitter(samples: list[float]) -> tuple[float | None, float | None]:
    if not samples:
        return None, None
    avg = sum(samples) / len(samples)
    jitter = sum(abs(x - avg) for x in samples) / len(samples)
    return round(avg, 2), round(jitter, 2)


# --------------------------------------------------------------------------- #
# ICMP-проверка (когда TCP-порт теста закрыт)
# --------------------------------------------------------------------------- #
def icmp_ping(ip: str, timeout: float = 1.0) -> float | None:
    """Средняя задержка ICMP (мс) или None, если ответа нет."""
    if dry_run():
        return None
    if is_windows():
        from .windows_network import icmp_ping as windows_icmp_ping

        return windows_icmp_ping(ip, timeout)
    cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3, check=False,
                             **hidden_subprocess_kwargs())
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    match = _PING_RE.search((res.stdout or "") + (res.stderr or ""))
    if not match or res.returncode != 0:
        return None
    try:
        return float(match.group(1).replace(",", "."))
    except ValueError:
        return None


def probe(ip: str, port: int = DEFAULT_PORT, timeout: float = 0.8) -> dict:
    """Быстрая проверка участника: {"online": bool, "rtt_ms": float|None, "method": str}.

    Сначала пробуем TCP-порт теста скорости (он открыт, только пока клиент
    участника подключён), при отказе — ICMP.
    """
    started = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            rtt = (time.perf_counter() - started) * 1000
        return {"online": True, "rtt_ms": round(rtt, 1), "method": "tcp"}
    except OSError:
        pass
    rtt = icmp_ping(ip, timeout=1.0)
    if rtt is not None:
        return {"online": True, "rtt_ms": round(rtt, 1), "method": "icmp"}
    return {"online": False, "rtt_ms": None, "method": ""}


# --------------------------------------------------------------------------- #
# Слушатель на стороне участника
# --------------------------------------------------------------------------- #
class _Handler(socketserver.BaseRequestHandler):
    timeout = 30

    def _readline(self, limit: int = 128) -> str:
        data = b""
        while b"\n" not in data and len(data) < limit:
            # Never consume binary payload or the next command after the newline.
            chunk = self.request.recv(1)
            if not chunk:
                break
            data += chunk
        return data.decode("ascii", "replace").strip()

    def _send(self, text: str) -> None:
        self.request.sendall(text.encode("ascii") + b"\n")

    def handle(self) -> None:  # noqa: C901 — простой линейный протокол
        self.request.settimeout(self.timeout)
        server: PeerListener = self.server.listener  # type: ignore[attr-defined]
        server.connections += 1
        try:
            # Соединение живёт до закрытия клиентом: PING можно повторять,
            # а после DOWN/UP — выполнить следующую команду.
            while True:
                try:
                    line = self._readline()
                except (OSError, socket.timeout):
                    return
                if not line:
                    return
                parts = line.split()
                if len(parts) < 2 or parts[0] != MAGIC:
                    self._send("ERR bad request")
                    return
                command = parts[1].upper()
                if command == "PING":
                    self._send("PONG")
                    continue
                try:
                    size = int(parts[2]) if len(parts) > 2 else 0
                except ValueError:
                    size = 0
                if size <= 0 or size > MAX_BYTES:
                    self._send("ERR bad size")
                    return
                if command == "DOWN":
                    self._send(f"DATA {size}")
                    block = os.urandom(CHUNK)
                    left = size
                    while left > 0:
                        n = min(len(block), left)
                        self.request.sendall(block[:n])
                        left -= n
                    continue
                if command == "UP":
                    self._send("READY")
                    started = time.perf_counter()
                    received = 0
                    while received < size:
                        chunk = self.request.recv(CHUNK)
                        if not chunk:
                            break
                        received += len(chunk)
                    self._send(f"OK {received} {time.perf_counter() - started:.6f}")
                    continue
                self._send("ERR unknown command")
                return
        except (OSError, socket.timeout):
            pass
        finally:
            server.connections -= 1


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class PeerListener:
    """Принимает тесты скорости от участников сети, пока клиент подключён."""

    def __init__(self, slug: str, vpn_ip: str, cidr: str, iface: str = "",
                 port: int = DEFAULT_PORT, log=None, firewall: bool = True):
        self.slug = slug
        self.vpn_ip = vpn_ip
        self.cidr = cidr
        self.iface = iface
        self.port = port
        self.log = log
        self.firewall = firewall and is_windows()
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self._rule_created = False
        self.connections = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    @property
    def running(self) -> bool:
        return self._server is not None

    @property
    def rule_name(self) -> str:
        return f"CSL-VPN speedtest ({self.slug})"

    def _info(self, message: str) -> None:
        if self.log is not None:
            self.log.info("speedtest", message)

    def _warn(self, message: str) -> None:
        if self.log is not None:
            self.log.warn("speedtest", message)

    # ------------------------------------------------------------------ #
    def start(self, wait: float = 12.0) -> bool:
        """Поднимает слушатель. Возвращает False, если VPN-адрес так и не появился."""
        if dry_run():
            self._info(f"{self.slug}: dry-run, слушатель теста скорости не запускается")
            return False
        with self._lock:
            if self._server is not None:
                return True
            deadline = time.monotonic() + wait
            server = None
            while time.monotonic() < deadline:
                try:
                    server = _Server((self.vpn_ip, self.port), _Handler)
                    break
                except OSError:
                    time.sleep(0.5)
            if server is None:
                self._warn(f"{self.slug}: адрес {self.vpn_ip} недоступен — "
                           f"тесты скорости от участников приниматься не будут")
                return False
            server.listener = self  # type: ignore[attr-defined]
            self._server = server
            self._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.5},
                                            name=f"cslvpn-speedtest-{self.slug}", daemon=True)
            self._thread.start()
            self._info(f"{self.slug}: слушатель теста скорости на {self.vpn_ip}:{self.port}")
        if self.firewall:
            threading.Thread(target=self._open_firewall, name="cslvpn-fw", daemon=True).start()
        return True

    def _open_firewall(self) -> None:
        """Правило брандмауэра Windows: только интерфейс туннеля и подсеть сети."""
        for attempt in range(6):
            if self.iface and adapter_exists(self.iface):
                break
            time.sleep(2.0)
        script = (
            f"Remove-NetFirewallRule -DisplayName '{self.rule_name}' -ErrorAction SilentlyContinue; "
            f"New-NetFirewallRule -DisplayName '{self.rule_name}' -Direction Inbound -Action Allow "
            f"-Protocol TCP -LocalPort {self.port} -LocalAddress '{self.vpn_ip}' "
            f"-RemoteAddress '{self.cidr}'"
            + (f" -InterfaceAlias '{self.iface}'" if self.iface else "")
            + " -Profile Any | Out-Null; 'ok'"
        )
        for attempt in range(2):
            try:
                res = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                                     capture_output=True, text=True, timeout=60, check=False,
                                     **hidden_subprocess_kwargs())
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
                self._warn(f"{self.slug}: не удалось создать правило брандмауэра: {exc}")
                return
            if res.returncode == 0:
                self._rule_created = True
                self._info(f"{self.slug}: правило брандмауэра «{self.rule_name}» создано "
                           f"(интерфейс {self.iface or '—'}, подсеть {self.cidr})")
                return
            time.sleep(5.0)
        self._warn(f"{self.slug}: правило брандмауэра не создано: "
                   f"{(res.stderr or '').strip()[:200]}")

    def stop(self) -> None:
        with self._lock:
            server, self._server = self._server, None
            thread, self._thread = self._thread, None
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except OSError:
                pass
        if thread is not None:
            thread.join(timeout=3)
        if self._rule_created:
            self._rule_created = False
            try:
                subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                     f"Remove-NetFirewallRule -DisplayName '{self.rule_name}' "
                     "-ErrorAction SilentlyContinue"],
                    capture_output=True, text=True, timeout=60, check=False,
                    **hidden_subprocess_kwargs())
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                pass
        if server is not None:
            self._info(f"{self.slug}: слушатель теста скорости остановлен")


# --------------------------------------------------------------------------- #
# Клиентская часть
# --------------------------------------------------------------------------- #
def _recv_line(sock: socket.socket, limit: int = 128) -> str:
    data = b""
    while b"\n" not in data and len(data) < limit:
        # DATA header and binary payload can arrive in the same TCP packet.
        # Read only the line; a larger recv would discard bytes of the payload.
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data.decode("ascii", "replace").strip()


def _recv_exact(sock: socket.socket, size: int, progress=None) -> int:
    received = 0
    while received < size:
        chunk = sock.recv(min(CHUNK, size - received))
        if not chunk:
            break
        received += len(chunk)
        if progress:
            progress(received, size)
    return received


def _peer_down(sock: socket.socket, size: int, progress=None) -> tuple[int, float]:
    sock.sendall(f"{MAGIC} DOWN {size}\n".encode())
    line = _recv_line(sock)
    if not line.startswith("DATA"):
        raise OSError(line or "участник не ответил")
    started = time.perf_counter()
    received = _recv_exact(sock, size, progress)
    return received, time.perf_counter() - started


def _peer_up(sock: socket.socket, size: int, progress=None) -> tuple[int, float]:
    sock.sendall(f"{MAGIC} UP {size}\n".encode())
    line = _recv_line(sock)
    if line != "READY":
        raise OSError(line or "участник не ответил")
    block = os.urandom(CHUNK)
    left = size
    started = time.perf_counter()
    while left > 0:
        n = min(len(block), left)
        sock.sendall(block[:n])
        left -= n
        if progress:
            progress(size - left, size)
    reply = _recv_line(sock)
    elapsed = time.perf_counter() - started
    if not reply.startswith("OK"):
        raise OSError(reply or "участник не подтвердил приём")
    return size, elapsed


def peer_test(ip: str, port: int = DEFAULT_PORT, size: int = 8 * 1024 * 1024,
              direction: str = "both", progress=None, timeout: float = 5.0,
              log=None) -> SpeedTestResult:
    """Замер скорости до другого клиента сети (внутри туннеля)."""
    result = SpeedTestResult(target=f"{ip}:{port}")
    if dry_run():
        result.error = "Режим проверки (CSLVPN_DRY_RUN=1): тест не выполняется"
        return result
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(max(timeout, 30.0))
            samples: list[float] = []
            for _ in range(5):
                started = time.perf_counter()
                sock.sendall(f"{MAGIC} PING\n".encode())
                if _recv_line(sock) != "PONG":
                    raise OSError("участник не ответил на PING")
                samples.append((time.perf_counter() - started) * 1000)
            result.ping_ms, result.jitter_ms = _avg_jitter(samples)

            if direction in {"both", "down"}:
                received, seconds = _peer_down(sock, size,
                                               lambda done, total: progress and progress("down", done, total))
                if seconds < 0.7 and size * 4 <= MAX_BYTES:
                    # Быстрый канал: короткий замер завышает скорость — повторяем крупнее.
                    received, seconds = _peer_down(
                        sock, size * 4,
                        lambda done, total: progress and progress("down", done, total))
                result.bytes_down, result.seconds = received, seconds
                result.download_mbps = _mbps(received, seconds)
            if direction in {"both", "up"}:
                sent, seconds = _peer_up(sock, size,
                                         lambda done, total: progress and progress("up", done, total))
                result.bytes_up = sent
                result.seconds += seconds
                result.upload_mbps = _mbps(sent, seconds)
    except (OSError, socket.timeout) as exc:
        result.error = (f"Участник {ip} не отвечает на тест скорости "
                        f"(порт {port}): {exc}")
        if log is not None:
            log.warn("speedtest", result.error)
    return result


def server_test(base_url: str, token: str, size: int = 8 * 1024 * 1024,
                progress=None, log=None) -> SpeedTestResult:
    """Замер скорости до сервера: панель внутри туннеля."""
    result = SpeedTestResult(target=base_url)
    if not base_url:
        result.error = "Сервер не сообщил адрес панели внутри туннеля"
        return result
    api = ServerApi(base_url, timeout=10, log=log)
    try:
        samples = api.latency(5)
        result.ping_ms, result.jitter_ms = _avg_jitter(samples)
        received, seconds = api.speedtest_download(
            token, size, lambda done, total: progress and progress("down", done, total))
        if seconds < 0.7 and size * 4 <= MAX_BYTES:
            received, seconds = api.speedtest_download(
                token, size * 4, lambda done, total: progress and progress("down", done, total))
        result.bytes_down, result.seconds = received, seconds
        result.download_mbps = _mbps(received, seconds)
        sent, seconds = api.speedtest_upload(
            token, size, lambda done, total: progress and progress("up", done, total))
        result.bytes_up = sent
        result.seconds += seconds
        result.upload_mbps = _mbps(sent, seconds)
    except ApiError as exc:
        result.error = str(exc)
        if log is not None:
            log.warn("speedtest", result.error)
    return result
