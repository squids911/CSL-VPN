"""Isolated application-core integration for service development and tests.

Only non-secret settings are remotely accessible. This runtime does not start
connections or the monitor. It must not be enabled alongside a local GUI core
against the same profile: production single-owner migration is not done yet.
"""
from __future__ import annotations

import ipaddress
import re
import threading

from .api import ServerApi
from .core import ClientCore
from .service_jobs import DiscoveryJobs
from .service_app import snapshot_for_state
from .settings import PROTOCOLS

APP_SETTINGS = frozenset({'auto_connect', 'auto_reconnect'})
_NETWORK_ID = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z')


def valid_network_id(value: object) -> bool:
    # Never accept truncated display identifiers or paths as network IDs.
    return type(value) is str and _NETWORK_ID.fullmatch(value) is not None


def validate_app_settings(changes: object) -> dict[str, bool]:
    if (type(changes) is not dict or not changes or set(changes) - APP_SETTINGS
            or any(type(value) is not bool for value in changes.values())):
        raise ValueError('invalid application settings')
    return dict(changes)


def _public_networks(items: object) -> dict:
    """Copy a bounded allowlist of fields; never relay unknown server fields."""
    if type(items) is not list:
        raise ValueError('invalid network list')
    result = []
    known_protocols = {name for name, _label in PROTOCOLS}
    for item in items:
        if len(result) == 8:
            break
        if type(item) is not dict or not valid_network_id(item.get('slug')):
            continue
        name = item.get('name')
        if type(name) is not str:
            continue
        try:
            cidr = str(ipaddress.ip_network(item.get('cidr'), strict=False))
        except (ValueError, TypeError):
            continue
        protocols = item.get('protocols')
        if type(protocols) is not list:
            continue
        protocols = [p for p in protocols if type(p) is str and p in known_protocols][:len(PROTOCOLS)]
        result.append({'slug': item['slug'], 'name': name[:32], 'cidr': cidr,
                       'protocols': protocols,
                       'requires_password': item.get('requires_password') is True})
    return {'networks': result, 'truncated': len(items) > len(result)}


class ServiceApplication:
    """Own a single core and serialize all currently exposed operations."""

    def __init__(self, store):
        self._lock = threading.RLock()
        self._core = ClientCore(state_store=store)
        self._jobs = DiscoveryJobs(self._discover_networks)

    def _discover_networks(self):
        # This read-only operation does not hold the core lock during network IO.
        with self._lock:
            server = self._core.state.server
        return _public_networks(ServerApi(server, timeout=5).networks())

    def start_discovery(self):
        return self._jobs.start()

    def discovery_status(self, job_id):
        return self._jobs.get(job_id)

    def close(self):
        self._jobs.close()

    def snapshot(self) -> dict:
        with self._lock:
            state = self._core.state
            snapshot = snapshot_for_state(state)
            for item, slug in zip(snapshot['networks'], state.networks):
                item['auto_connect_editable'] = valid_network_id(slug)
            return snapshot

    def get_settings(self) -> dict[str, bool]:
        with self._lock:
            return {name: getattr(self._core.state, name) for name in sorted(APP_SETTINGS)}

    def update_settings(self, changes: object) -> dict[str, bool]:
        checked = validate_app_settings(changes)
        with self._lock:
            old = {name: getattr(self._core.state, name) for name in checked}
            for name, value in checked.items():
                setattr(self._core.state, name, value)
            try:
                self._core.save()
            except Exception:
                for name, value in old.items():
                    setattr(self._core.state, name, value)
                raise RuntimeError('application settings unavailable') from None
            return self.get_settings()

    def update_network_auto_connect(self, slug: object, enabled: object) -> dict:
        if not valid_network_id(slug) or type(enabled) is not bool:
            raise ValueError('invalid network setting')
        with self._lock:
            profile = self._core.state.networks.get(slug)
            if profile is None:
                raise RuntimeError('network unavailable')
            old = profile.auto_connect
            profile.auto_connect = enabled
            try:
                self._core.save()
            except Exception:
                profile.auto_connect = old
                raise RuntimeError('network setting unavailable') from None
            return {'auto_connect': profile.auto_connect}
