"""Small, strict JSON protocol for the experimental local service channel.

Only a health query is supported. No paths, shell, profiles or secrets are
accepted. Transport authentication/authorization is the Windows pipe DACL.
"""
from __future__ import annotations

import json

MAX_MESSAGE = 4096
PROTOCOL_VERSION = 1


def response_for(data: bytes) -> bytes:
    """Process a single frame without ever returning input data or exceptions."""
    try:
        if not data or len(data) > MAX_MESSAGE:
            raise ValueError("bad length")
        value = json.loads(data.decode("utf-8"))
        if not isinstance(value, dict) or set(value) != {"version", "method"}:
            raise ValueError("bad request")
        if type(value["version"]) is not int or value["version"] != PROTOCOL_VERSION:
            raise ValueError("bad version")
        if value["method"] != "status" or type(value["method"]) is not str:
            raise ValueError("unknown method")
        result = {"ok": True, "version": PROTOCOL_VERSION,
                  "service": "running", "capabilities": ["status"]}
    except (ValueError, UnicodeError, RecursionError):
        result = {"ok": False, "error": "invalid request"}
    return json.dumps(result, separators=(",", ":")).encode("utf-8")
