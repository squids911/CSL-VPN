"""HTTP-клиент к API CSL-VPN (только стандартная библиотека)."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ApiError(RuntimeError):
    def __init__(self, message: str, status: int = 0, payload: Any = None):
        super().__init__(message)
        self.status = status
        self.payload = payload


class ServerApi:
    def __init__(self, base_url: str, timeout: float = 15.0, allow_insecure: bool = False):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._ctx = ssl.create_default_context()
        if allow_insecure:
            # Только для лабораторного домена с самоподписанным сертификатом.
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE

    # ----------------------------------------------------------------- #
    def _request(self, method: str, path: str, *, payload: dict | None = None,
                 token: str | None = None, query: dict | None = None) -> Any:
        url = f"{self.base_url}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None
        headers = {"Accept": "application/json", "User-Agent": "cslvpn-client/0.1"}
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as resp:
                body = resp.read()
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                parsed = json.loads(body)
                detail = parsed.get("detail") or parsed
            except Exception:  # noqa: BLE001
                detail = body.decode(errors="replace")[:400]
            raise ApiError(str(detail), exc.code, detail) from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"Нет связи с сервером {self.base_url}: {exc.reason}") from exc
        except TimeoutError as exc:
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
        """Параметры для Android-мастера: профили, QR, L2TP PSK."""
        return self._request("GET", "/api/v1/android/provisioning", token=token)

    def heartbeat(self, token: str, member_id: int, rx: int, tx: int,
                  endpoint: str = "", protocol: str = "", version: str = "0.1.0") -> dict:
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
