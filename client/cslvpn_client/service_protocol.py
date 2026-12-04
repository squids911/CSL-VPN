"""Strict JSON protocol for the experimental local service channel.

Only health and a read-only, redacted application snapshot are supported.
No paths, shell, profile configuration or secrets are accepted from clients.
"""
from __future__ import annotations

import json

MAX_MESSAGE = 4096
PROTOCOL_VERSION = 1


def response_for(data: bytes, snapshot_provider=None) -> bytes:
    """Process one bounded frame without returning input data or exceptions."""
    try:
        if not data or len(data) > MAX_MESSAGE:
            raise ValueError("bad length")
        value = json.loads(data.decode("utf-8"))
        if not isinstance(value, dict) or set(value) != {"version", "method"}:
            raise ValueError("bad request")
        if type(value["version"]) is not int or value["version"] != PROTOCOL_VERSION:
            raise ValueError("bad version")
        method = value["method"]
        if type(method) is not str:
            raise ValueError("bad method")
        if method == "status":
            capabilities = ["status"] + (["app_snapshot"] if snapshot_provider else [])
            result = {"ok": True, "version": PROTOCOL_VERSION,
                      "service": "running", "capabilities": capabilities}
        elif method == "app_snapshot" and snapshot_provider:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION, "app": snapshot_provider()}
            except Exception:
                result = {"ok": False, "error": "application state unavailable"}
        else:
            raise ValueError("unknown method")
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_MESSAGE:
            return b'{"ok":false,"error":"response too large"}'
        return encoded
    except (ValueError, UnicodeError, RecursionError):
        return b'{"ok":false,"error":"invalid request"}'
