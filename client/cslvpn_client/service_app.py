"""Read-only application snapshot for the experimental Windows service.

The ordinary GUI still owns and writes profiles. This service does not connect
or disconnect VPNs and is not included in the installer. Profiles and secrets
are not transferred over IPC; only explicit display fields are copied.
"""
from __future__ import annotations

import json
import ipaddress
from pathlib import Path
from dataclasses import fields

from .settings import ClientState, NetworkProfile, PROTOCOLS, data_dir, _LEGACY_KEYS

MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_NETWORKS = 8


def _short(value: object, maxlen: int = 64) -> str:
    return value[:maxlen] if isinstance(value, str) else ""


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate legacy profile field')
        value[key] = item
    return value


def _validate_legacy_shape(value: object) -> None:
    """Never import a partially interpreted legacy profile into the service."""
    if type(value) is not dict:
        raise ValueError('invalid client state')
    known = {item.name for item in fields(ClientState)} | set(_LEGACY_KEYS)
    if set(value) - known:
        raise ValueError('unknown legacy profile field')
    networks = value.get('networks', {})
    if type(networks) is not dict:
        raise ValueError('invalid legacy networks')
    network_fields = {item.name for item in fields(NetworkProfile)}
    for slug, network in networks.items():
        if (type(slug) is not str or not slug or type(network) is not dict
                or set(network) - network_fields):
            raise ValueError('invalid legacy network')
        if 'slug' in network and network['slug'] != slug:
            raise ValueError('legacy network identifier mismatch')
    # from_dict only migrates the old single-network form when both these
    # fields are present. Reject a partial or mixed form rather than silently
    # dropping tokens or configurations.
    token, slug = value.get('agent_token'), value.get('network_slug')
    has_legacy = any(value.get(key) not in (None, '', {}, []) for key in _LEGACY_KEYS)
    if has_legacy and (networks or type(token) is not str or not token
                       or type(slug) is not str or not slug):
        raise ValueError('incomplete or mixed legacy network')
    for key in ('configs', 'protocol_info'):
        if key in value and value[key] is not None and type(value[key]) is not dict:
            raise ValueError('invalid legacy network configuration')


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
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))
    _validate_legacy_shape(value)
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
