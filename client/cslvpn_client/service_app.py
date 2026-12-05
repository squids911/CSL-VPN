"""Read-only application snapshot for the experimental Windows service.

The ordinary GUI still owns and writes profiles. This service does not connect
or disconnect VPNs and is not included in the installer. Profiles and secrets
are not transferred over IPC; only explicit display fields are copied.
"""
from __future__ import annotations

import json
import ipaddress
from pathlib import Path

from .settings import ClientState, PROTOCOLS, data_dir

MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_NETWORKS = 8


def _short(value: object, maxlen: int = 64) -> str:
    return value[:maxlen] if isinstance(value, str) else ""


def load_client_state(path: Path | None = None) -> ClientState:
    """Read the current profile without changing it; fail closed on bad JSON."""
    path = path or data_dir() / "client.json"
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return ClientState()
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("client state too large")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("invalid client state")
    return ClientState.from_dict(value)


def application_snapshot(path: Path | None = None) -> dict:
    return snapshot_for_state(load_client_state(path))


def snapshot_for_state(state: ClientState) -> dict:
    """Copy only explicitly allowed, non-secret fields from a client state."""
    networks = []
    for slug, p in list(state.networks.items())[:MAX_NETWORKS]:
        protocol = p.protocol if isinstance(p.protocol, str) and p.protocol in {x[0] for x in PROTOCOLS} else ""
        try:
            ip = str(ipaddress.ip_address(p.vpn_ip))
        except (ValueError, TypeError):
            ip = ""
        networks.append({"slug": _short(slug, 32), "name": _short(p.name, 32),
                         "protocol": protocol, "vpn_ip": ip,
                         "enrolled": p.enrolled is True, "auto_connect": p.auto_connect is True})
    return {"networks": networks, "total_networks": len(state.networks),
            "truncated": len(state.networks) > MAX_NETWORKS,
            "auto_connect": state.auto_connect is True}
