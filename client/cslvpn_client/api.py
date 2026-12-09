"""HTTP-клиент к API CSL-VPN (только стандартная библиотека)."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .settings import CLIENT_VERSION

CHUNK = 64 * 1024
MAX_JSON_RESPONSE_BYTES = 4 * 1024 * 1024


class ApiError(RuntimeError):
    def __init__(self, message: str, status: int = 0, payload: Any = None):
        super().__init__(message)
        self.status = status
        self.payload = payload


class _ProgressBody:
    """Тело запроса из повторяющегося буфера с отчётом о прогрессе."""

    def __init__(self, size: int, progress=None, chunk: int = CHUNK):
        self._left = size
        self._total = size
        self._progress = progress
        self._chunk = chunk
        self._buffer = b"\0" * min(chunk, max(size, 1))

    def __len__(self) -> int:
        return self._total

    def read(self, size: int = -1) -> bytes:
        if self._left <= 0:
            return b""
        n = self._left if size is None or size < 0 else min(size, self._left)
        n = min(n, len(self._buffer))
        data = self._buffer[:n]
        self._left -= n
        if self._progress:
            self._progress(self._total - self._left, self._total)
        return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not forward a service request or credentials to another URL."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ServerApi:
    def __init__(self, base_url: str, timeout: float = 15.0, allow_insecure: bool = False,
                 log=None, *, follow_redirects: bool = True, include_error_detail: bool = True):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.log = log
        self.follow_redirects = follow_redirects
        self.include_error_detail = include_error_detail
        self._ctx = ssl.create_default_context()
        if allow_insecure:
            # Только для лабораторного домена с самоподписанным сертификатом.
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE

    def _open(self, request, timeout):
        if self.follow_redirects:
            return urllib.request.urlopen(request, timeout=timeout, context=self._ctx)
        opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=self._ctx))
        return opener.open(request, timeout=timeout)

    # ----------------------------------------------------------------- #
    def _debug(self, message: str) -> None:
        if self.log is not None:
            self.log.debug_("api", message)

    def _request(self, method: str, path: str, *, payload: dict | None = None,
                 token: str | None = None, query: dict | None = None,
                 timeout: float | None = None) -> Any:
        url = f"{self.base_url}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None
        headers = {"Accept": "application/json",
                   "User-Agent": f"cslvpn-client/{CLIENT_VERSION}"}
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        started = time.perf_counter()
        try:
            with self._open(req, timeout or self.timeout) as resp:
                body = resp.read(MAX_JSON_RESPONSE_BYTES + 1)
                if len(body) > MAX_JSON_RESPONSE_BYTES:
                    raise ApiError("Ответ сервера слишком велик")
                self._debug(f"{method} {path} → {resp.status} "
                            f"({(time.perf_counter() - started) * 1000:.0f} мс)")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            if not self.include_error_detail:
                exc.close()
                self._debug(f"{method} {path} → HTTP {exc.code}")
                raise ApiError(f"HTTP {exc.code}", exc.code) from None
            body = exc.read(4096)
            try:
                parsed = json.loads(body)
                detail = parsed.get("detail") or parsed
            except Exception:  # noqa: BLE001
                detail = body.decode(errors="replace")[:400]
            self._debug(f"{method} {path} → HTTP {exc.code}: {detail}")
            raise ApiError(str(detail), exc.code, detail) from exc
        except urllib.error.URLError as exc:
            self._debug(f"{method} {path} → нет связи: {exc.reason}")
            raise ApiError(f"Нет связи с сервером {self.base_url}: {exc.reason}") from exc
        except TimeoutError as exc:
            self._debug(f"{method} {path} → таймаут")
            raise ApiError("Сервер не ответил вовремя") from exc

    # ----------------------------------------------------------------- #
    def health(self) -> dict:
        return self._request("GET", "/api/v1/health")

    def version(self) -> dict:
        return self._request("GET", "/api/v1/version")

    def networks(self) -> list[dict]:
        return self._request("GET", "/api/v1/networks")

    def request_network(self, name: str, cidr: str, description: str, email: str) -> dict:
        """«Добавить новую сеть» из установщика (сеть ждёт одобрения админа)."""
        return self._request(
            "POST",
            "/api/v1/networks/request",
            payload={"name": name, "cidr": cidr, "description": description, "email": email},
        )

    def enroll(self, *, network_slug: str, hostname: str, device_os: str, device_arch: str,
               device_id: str, protocol: str, token: str = "", email: str = "",
               master_password: str = "", platform: str = "desktop") -> dict:
        return self._request(
            "POST",
            "/api/v1/enroll",
            payload={
                "network_slug": network_slug,
                "hostname": hostname,
                "device_os": device_os,
                "device_arch": device_arch,
                "device_id": device_id,
                "protocol": protocol,
                "token": token or None,
                "master_password": master_password or None,
                "email": email or None,
                "platform": platform,
            },
        )

    def android_provisioning(self, token: str) -> dict:
        """Параметры для Android-мастера: профиль WireGuard и QR-код."""
        return self._request("GET", "/api/v1/android/provisioning", token=token)

    def heartbeat(self, token: str, member_id: int, rx: int, tx: int,
                  endpoint: str = "", protocol: str = "", version: str = CLIENT_VERSION) -> dict:
        return self._request(
            "POST",
            "/api/v1/heartbeat",
            payload={
                "member_id": member_id,
                "rx_bytes": rx,
                "tx_bytes": tx,
                "endpoint": endpoint,
                "protocol": protocol,
                "version": version,
            },
            token=token,
        )

    def me(self, token: str) -> dict:
        return self._request("GET", "/api/v1/me", token=token)

    def config(self, token: str, member_id: int, protocol: str | None = None) -> dict:
        return self._request(
            "POST", "/api/v1/config", payload={"member_id": member_id, "protocol": protocol}, token=token
        )

    def peers(self, token: str) -> dict:
        """Участники сети устройства: имя, адрес, онлайн, трафик."""
        return self._request("GET", "/api/v1/peers", token=token)

    def exit_nodes(self, token: str) -> list[dict]:
        """Узлы выхода в интернет (контекстное меню «Интернет через…»)."""
        payload = self._request("GET", "/api/v1/exit-nodes", token=token)
        return payload if isinstance(payload, list) else []

    # ----------------------------------------------------------------- #
    # Обновление клиента и диагностика
    # ----------------------------------------------------------------- #
    def client_version(self) -> dict:
        """Актуальная версия клиента на сервере + постоянные ссылки на сборки."""
        return self._request("GET", "/api/v1/client-version")

    def upload_log(self, token: str, text: str, reason: str = "manual",
                   timeout: float = 60) -> dict:
        """Отправляет журнал на сервер для диагностики (текст, ≤1 МБ)."""
        url = f"{self.base_url}/api/v1/logs?" + urllib.parse.urlencode({"reason": reason})
        data = text.encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "text/plain; charset=utf-8",
            "Content-Length": str(len(data)),
            "User-Agent": f"cslvpn-client/{CLIENT_VERSION}",
        }, method="POST")
        try:
            with self._open(req, timeout) as resp:
                import json as _json

                return _json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            raise ApiError(f"Отправка журнала: HTTP {exc.code}", exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiError(f"Отправка журнала: нет связи ({exc})") from exc

    # ----------------------------------------------------------------- #
    # Тест скорости до сервера (внутри туннеля)
    # ----------------------------------------------------------------- #
    def latency(self, samples: int = 5) -> list[float]:
        """Задержка до панели (мс) — по времени ответа на /health."""
        result: list[float] = []
        for _ in range(max(1, samples)):
            started = time.perf_counter()
            self._request("GET", "/api/v1/health", timeout=5)
            result.append((time.perf_counter() - started) * 1000)
        return result

    def speedtest_download(self, token: str, size: int, progress=None,
                           timeout: float = 60) -> tuple[int, float]:
        """Скачивает size байт из /speedtest/down. Возвращает (байт, секунды)."""
        url = f"{self.base_url}/api/v1/speedtest/down?" + urllib.parse.urlencode({"size": size})
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": f"cslvpn-client/{CLIENT_VERSION}",
            "Cache-Control": "no-store",
        })
        total = 0
        started = time.perf_counter()
        try:
            with self._open(req, timeout) as resp:
                while True:
                    chunk = resp.read(CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if progress:
                        progress(total, size)
        except urllib.error.HTTPError as exc:
            raise ApiError(f"Тест скорости: HTTP {exc.code}", exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiError(f"Тест скорости: нет связи ({exc})") from exc
        return total, time.perf_counter() - started

    def speedtest_upload(self, token: str, size: int, progress=None,
                         timeout: float = 60) -> tuple[int, float]:
        """Отправляет size байт в /speedtest/up. Возвращает (байт, секунды)."""
        url = f"{self.base_url}/api/v1/speedtest/up"
        body = _ProgressBody(size, progress)
        req = urllib.request.Request(url, data=body, headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
            "Content-Length": str(size),
            "User-Agent": f"cslvpn-client/{CLIENT_VERSION}",
        }, method="POST")
        started = time.perf_counter()
        try:
            with self._open(req, timeout) as resp:
                resp.read()
        except urllib.error.HTTPError as exc:
            raise ApiError(f"Тест скорости: HTTP {exc.code}", exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiError(f"Тест скорости: нет связи ({exc})") from exc
        return size, time.perf_counter() - started
