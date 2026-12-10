"""Isolated application-core integration for service development and tests.

Only non-secret settings are remotely accessible. This runtime does not start
connections or the monitor. It must not be enabled alongside a local GUI core
against the same profile: production single-owner migration is not done yet.
"""
from __future__ import annotations

import copy
import ipaddress
import re
import threading
import urllib.parse

from .api import ServerApi
from .core import ClientCore, NetworkSession
from .service_jobs import DiscoveryJobs
from .office import office_address
from .service_app import snapshot_for_state
from .settings import PROTOCOLS

APP_SETTINGS = frozenset({'auto_connect', 'auto_reconnect'})
# Protocol v1 wire-format assignments: append new bits only, never reorder or
# reuse. GUI and service can be on different versions during an upgrade.
# Биты 2..32 остаются зарезервированными за удалёнными протоколами
# (SSTP/L2TP/OpenVPN/SoftEther): их нельзя выдавать другим значениям, иначе
# старый GUI после обновления прочитает чужой протокол как свой.
PROTOCOL_BITS = {'wireguard': 1}
_NETWORK_ID = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z')


def valid_network_id(value: object) -> bool:
    # Never accept truncated display identifiers or paths as network IDs.
    return type(value) is str and _NETWORK_ID.fullmatch(value) is not None


def validate_app_settings(changes: object) -> dict[str, bool]:
    if (type(changes) is not dict or not changes or set(changes) - APP_SETTINGS
            or any(type(value) is not bool for value in changes.values())):
        raise ValueError('invalid application settings')
    return dict(changes)


def validate_office_changes(changes: object) -> dict:
    if (type(changes) is not dict or not changes
            or set(changes) - {'office_mode', 'office_host'}):
        raise ValueError('invalid office settings')
    checked = dict(changes)
    if 'office_mode' in checked and type(checked['office_mode']) is not bool:
        raise ValueError('invalid office mode')
    if 'office_host' in checked:
        if type(checked['office_host']) is not str or len(checked['office_host']) > 15:
            raise ValueError('invalid office host')
        checked['office_host'] = str(office_address(checked['office_host']))
    return checked


def available_protocols(profile) -> list[str]:
    """Match the local GUI: available stored profiles, or all if none exist."""
    configs = profile.configs if type(profile.configs) is dict else {}
    allowed = [key for key, _label in PROTOCOLS if key in configs]
    return allowed or [key for key, _label in PROTOCOLS]


def _display_network_cidr(value: object) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False)) if type(value) is str else ''
    except ValueError:
        return ''


def _display_office_host(value: object) -> str:
    try:
        return str(office_address(value)) if type(value) is str else ''
    except ValueError:
        return ''


def validate_server_url(value: object) -> str:
    """Validate a server base URL; HTTP is permitted only on loopback for tests."""
    if (type(value) is not str or not value or len(value) > 512 or not value.isascii()
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value) or '\\' in value):
        raise ValueError('invalid server URL')
    try:
        parts = urllib.parse.urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError('invalid server URL') from None
    if (parts.scheme not in {'https', 'http'} or not host or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment
            or '%' in parts.netloc or '?' in value or '#' in value or (port is not None and not 1 <= port <= 65535)
            or any(part in {'.', '..'} for part in parts.path.split('/'))):
        raise ValueError('invalid server URL')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        labels = host.split('.')
        if (len(host) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                    for label in labels)):
            raise ValueError('invalid server URL') from None
    if parts.scheme == 'http' and not (host == 'localhost' or (ip is not None and ip.is_loopback)):
        raise ValueError('insecure server URL')
    return value.rstrip('/')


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


def _service_api(server: str, **kwargs) -> ServerApi:
    return ServerApi(server, follow_redirects=False, include_error_detail=False, **kwargs)


class StartupStageError(RuntimeError):
    """Отказ на конкретной стадии старта службы.

    Сообщение короткое и без секретов: оно попадает в журнал установки и в окно
    Setup.exe, поэтому по нему должно быть сразу понятно, что чинить.
    """

    def __init__(self, stage: str, message: str):
        self.stage = stage
        super().__init__(f"{stage}: {message}")


def startup_stage_error(exc: BaseException) -> StartupStageError:
    """Перевести любое исключение стадии в StartupStageError без утечки данных."""
    if isinstance(exc, StartupStageError):
        return exc
    text = str(exc).strip().replace("\n", " ")[:300]
    return StartupStageError(getattr(exc, "csl_stage", "startup"),
                             f"{type(exc).__name__}: {text}" if text else type(exc).__name__)


class ServiceApplication:
    """Own a single core and serialize all currently exposed operations."""

    def __init__(self, store, enrollment_journal=None, *, tunnel_driver=None, tunnel_driver_factory=None):
        self._lock = threading.RLock()
        self._store = store
        self._closed = False
        self._journal = enrollment_journal
        self._core = ClientCore(state_store=store, api_factory=_service_api)
        self._jobs = DiscoveryJobs(self._discover_networks)
        self._enrollment_jobs = DiscoveryJobs(self._enroll) if enrollment_journal else None
        self._tunnels = None
        if tunnel_driver is not None and tunnel_driver_factory is not None:
            raise ValueError('multiple tunnel drivers')
        if tunnel_driver_factory is not None:
            # Recovery must finish before any workers can start or IPC opens.
            # Ошибку не подменяем типом: исходное исключение пробрасывается как
            # есть (на него опираются тесты и вызывающий код), а стадию отмечает
            # обёртка _stage в service_launcher.
            tunnel_driver = tunnel_driver_factory(self._tunnel_profile)
            tunnel_driver.recover()
        # Explicit protocol capabilities prevent enrolling a device for a
        # protocol this runtime cannot start. Existing legacy/test drivers with
        # no declaration retain their previous all-protocol behavior.
        supported = getattr(tunnel_driver, 'supported_protocols', None)
        known = frozenset(PROTOCOL_BITS)
        if supported is None:
            self._supported_protocols = known
        elif not isinstance(supported, (set, frozenset)) or not supported or not supported <= known:
            raise ValueError('invalid tunnel protocol capabilities')
        else:
            self._supported_protocols = frozenset(supported)
        if tunnel_driver is not None:
            from .service_tunnels import TunnelController
            state = self._core.state
            networks = {slug: bool(profile.enrolled and profile.auto_connect)
                        for slug, profile in state.networks.items()}
            self._tunnels = TunnelController(networks, tunnel_driver, global_auto=state.auto_connect,
                                             auto_reconnect=state.auto_reconnect)

    def _tunnel_profile(self, slug):
        # A worker operates on an immutable private copy and never holds the
        # app lock across network, filesystem or SCM operations.
        with self._lock:
            self._require_healthy()
            profile = self._core.state.networks.get(slug)
            if profile is None:
                raise RuntimeError('network unavailable')
            return validate_server_url(self._core.state.server), copy.deepcopy(profile)

    def _require_healthy(self):
        if self._closed or not self._store.healthy:
            raise RuntimeError('service profile unavailable')

    @property
    def supports_tunnels(self):
        return self._tunnels is not None

    def set_tunnel_desired(self, slug, enabled):
        if not valid_network_id(slug) or type(enabled) is not bool:
            raise ValueError('invalid tunnel request')
        with self._lock:
            self._require_healthy()
            profile = self._core.state.networks.get(slug)
            if (self._tunnels is None or profile is None or
                    (enabled and (not profile.enrolled or profile.protocol not in self._supported_protocols))):
                raise RuntimeError('network unavailable')
            return self._tunnels.set_desired(slug, enabled)

    def _require_tunnel_inactive(self, slug):
        if self._tunnels is not None and not self._tunnels.inactive(slug):
            raise RuntimeError('network is active')

    @property
    def supports_enrollment(self):
        return self._journal is not None

    def enrollment_recovery(self):
        with self._lock:
            self._require_healthy()
            if self._journal is None:
                raise RuntimeError('enrollment unavailable')
            record = self._journal.pending()
            if record is None:
                return {'state': 'clear'}
            profile = self._core.state.networks.get(record['network'])
            saved = (validate_server_url(self._core.state.server) == record['server'] and profile is not None
                     and profile.enrolled and profile.protocol == record['protocol']
                     and profile.protocol in profile.configs)
            return {'state': 'saved' if saved else 'recovery_required', 'network': record['network']}

    def acknowledge_saved_enrollment(self):
        """Clear only an intent whose complete profile was durably persisted.

        Never accept a journal ID or a general-purpose reset from the client.
        The profile is flushed again before the intent is removed.
        """
        with self._lock:
            state = self.enrollment_recovery()
            if state['state'] != 'saved':
                raise RuntimeError('saved enrollment unavailable')
            record = self._journal.pending()
            self._store.replace_durable(self._core.state)
            self._journal.finish(record)
            return {'state': 'clear'}

    def start_enrollment(self, slug, protocol, token, email, password):
        from .service_enrollment import validate_enrollment_request
        checked = validate_enrollment_request(slug, protocol, token, email, password)
        with self._lock:
            self._require_healthy()
            if self._journal is None or self._enrollment_jobs is None:
                raise RuntimeError('enrollment unavailable')
            if protocol not in self._supported_protocols:
                raise RuntimeError('protocol unavailable')
            if slug in self._core.state.networks or len(self._core.state.networks) >= 8:
                raise RuntimeError('network unavailable')
            server = validate_server_url(self._core.state.server)
            intent = self._journal.begin(server, slug, protocol)
            # After begin(), even thread-start failure leaves the intent behind.
            return self._enrollment_jobs.start(intent, *checked)

    def enrollment_status(self, job_id):
        with self._lock:
            self._require_healthy()
            if self._enrollment_jobs is None:
                raise RuntimeError('enrollment unavailable')
            return self._enrollment_jobs.get(job_id)

    def _enroll(self, intent, slug, protocol, token, email, password):
        from .service_enrollment import profile_from_response
        from .settings import device_id, hostname, platform_arch, platform_os
        try:
            with self._lock:
                self._require_healthy()
                if self._journal.pending() != intent:
                    raise RuntimeError('enrollment state changed')
            # The journal has already been flushed; never log request or reply.
            result = _service_api(intent['server'], timeout=15).enroll(
                network_slug=slug, hostname=hostname(), device_os=platform_os(),
                device_arch=platform_arch(), device_id=device_id(), protocol=protocol,
                token=token, email=email, master_password=password, platform='desktop')
            profile = profile_from_response(result, slug, protocol)
            with self._lock:
                self._require_healthy()
                if (self._journal.pending() != intent or validate_server_url(self._core.state.server) != intent['server']
                        or slug in self._core.state.networks):
                    raise RuntimeError('enrollment state changed')
                old_email = self._core.state.email
                self._core.state.networks[slug] = profile
                if email:
                    self._core.state.email = email
                try:
                    self._store.replace_durable(self._core.state)
                except BaseException:
                    self._core.state.networks.pop(slug, None)
                    self._core.state.email = old_email
                    raise
                self._core.sessions[slug] = NetworkSession(slug, profile)
                self._core._register_secrets()
                if self._tunnels is not None:
                    # If this fails, keep the durable enrollment intent so the
                    # already-saved profile is reconciled rather than retried.
                    self._tunnels.add_network(slug)
                self._journal.finish(intent)
            return {'outcome': 'complete'}
        except BaseException:
            # The server may have created the member even on timeout or 4xx.
            # Keep the durable intent and never relay exception/server details.
            return {'outcome': 'recovery_required'}

    def _discover_networks(self, server):
        # Capture the server when starting the job, not when the thread happens
        # to run. Network IO never holds the core lock.
        server = validate_server_url(server)
        result = _public_networks(_service_api(server, timeout=5).networks())
        for item in result['networks']:
            item['protocols'] = [p for p in item['protocols'] if p in self._supported_protocols]
        return result

    def start_discovery(self):
        with self._lock:
            self._require_healthy()
            return self._jobs.start(self._core.state.server)

    def discovery_status(self, job_id):
        with self._lock:
            self._require_healthy()
            return self._jobs.get(job_id)

    def close(self):
        with self._lock:
            self._closed = True
            self._jobs.close()
            if self._enrollment_jobs:
                self._enrollment_jobs.close()
            tunnels = self._tunnels
        # Never wait for workers while holding the app lock: a real driver
        # needs that lock to read its profile. Keep the owner lease until done.
        if tunnels is not None:
            tunnels.close()

    def get_server(self):
        with self._lock:
            self._require_healthy()
            # Legacy URLs containing credentials or invalid syntax are not echoed.
            return validate_server_url(self._core.state.server)

    def set_server(self, value):
        url = validate_server_url(value)
        with self._lock:
            self._require_healthy()
            old = self._core.state.server
            if url == old.rstrip('/'):
                return url
            if self._core.state.enrolled or (self._journal is not None and self._journal.pending() is not None):
                raise RuntimeError('server is fixed for registered or pending networks')
            api = _service_api(url, log=self._core.log)
            self._core.state.server = url
            try:
                self._core.save()
            except Exception:
                self._core.state.server = old
                raise RuntimeError('server setting unavailable') from None
            self._core.api = api
            # Old discovery results may refer to another server; invalidate them.
            self._jobs.invalidate()
            return url

    def snapshot(self) -> dict:
        with self._lock:
            self._require_healthy()
            state = self._core.state
            snapshot = snapshot_for_state(state)
            for item, (slug, profile) in zip(snapshot['networks'], state.networks.items()):
                item['auto_connect_editable'] = valid_network_id(slug)
                available = set(available_protocols(profile)) & self._supported_protocols
                item['protocol_mask'] = sum(PROTOCOL_BITS.get(key, 0) for key in available)
                item['network_cidr'] = _display_network_cidr(profile.network_cidr)
                item['office_mode'] = profile.office_mode is True
                item['office_host'] = _display_office_host(profile.office_host)
                if self._tunnels is not None:
                    item['tunnel'] = self._tunnels.status(slug)
            return snapshot

    def get_settings(self) -> dict[str, bool]:
        with self._lock:
            self._require_healthy()
            return {name: getattr(self._core.state, name) for name in sorted(APP_SETTINGS)}

    def update_settings(self, changes: object) -> dict[str, bool]:
        checked = validate_app_settings(changes)
        with self._lock:
            self._require_healthy()
            old = {name: getattr(self._core.state, name) for name in checked}
            for name, value in checked.items():
                setattr(self._core.state, name, value)
            try:
                self._core.save()
            except Exception:
                for name, value in old.items():
                    setattr(self._core.state, name, value)
                raise RuntimeError('application settings unavailable') from None
            if self._tunnels is not None and 'auto_reconnect' in checked:
                self._tunnels.set_auto_reconnect(checked['auto_reconnect'])
            return self.get_settings()

    def update_network_auto_connect(self, slug: object, enabled: object) -> dict:
        if not valid_network_id(slug) or type(enabled) is not bool:
            raise ValueError('invalid network setting')
        with self._lock:
            self._require_healthy()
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

    def update_network_protocol(self, slug: object, protocol: object) -> str:
        # This only persists the next protocol; it must never switch a live
        # tunnel or silently reconnect it. Tunnel control is not implemented.
        if (not valid_network_id(slug) or type(protocol) is not str
                or protocol not in {name for name, _ in PROTOCOLS}):
            raise ValueError('invalid protocol setting')
        with self._lock:
            self._require_healthy()
            profile = self._core.state.networks.get(slug)
            session = self._core.sessions.get(slug)
            if profile is None or not profile.enrolled:
                raise RuntimeError('network unavailable')
            if protocol not in self._supported_protocols or protocol not in available_protocols(profile):
                raise RuntimeError('protocol unavailable')
            if session and (session.busy or session.status.state not in {'idle', 'error'}):
                raise RuntimeError('network is active')
            self._require_tunnel_inactive(slug)
            old = profile.protocol
            if old == protocol:
                return protocol
            profile.protocol = protocol
            try:
                self._core.save()
            except Exception:
                profile.protocol = old
                raise RuntimeError('network setting unavailable') from None
            return profile.protocol

    def remove_inactive_network(self, slug: object) -> None:
        """Forget a local inactive profile; never deregister it on the server.

        Do not remove the only copy while an enrollment intent is unresolved.
        Tunnel management is not enabled in this experimental runtime.
        """
        if not valid_network_id(slug):
            raise ValueError('invalid network identifier')
        with self._lock:
            self._require_healthy()
            profile = self._core.state.networks.get(slug)
            session = self._core.sessions.get(slug)
            if profile is None:
                raise RuntimeError('network unavailable')
            if session and (session.busy or session.status.state not in {'idle', 'error'}):
                raise RuntimeError('network is active')
            self._require_tunnel_inactive(slug)
            if self._journal is not None:
                pending = self._journal.pending()
                if pending is not None and pending['network'] == slug:
                    raise RuntimeError('network enrollment requires recovery')
            del self._core.state.networks[slug]
            try:
                self._store.replace_durable(self._core.state)
            except BaseException:
                self._core.state.networks[slug] = profile
                raise
            self._core.sessions.pop(slug, None)
            if self._tunnels is not None:
                self._tunnels.remove_inactive(slug)

    def update_network_office(self, slug: object, changes: object) -> dict:
        if not valid_network_id(slug):
            raise ValueError('invalid network identifier')
        checked = validate_office_changes(changes)
        with self._lock:
            self._require_healthy()
            profile = self._core.state.networks.get(slug)
            if profile is None:
                raise RuntimeError('network unavailable')
            self._require_tunnel_inactive(slug)
            enabled = checked.get('office_mode', profile.office_mode)
            host = checked.get('office_host', profile.office_host)
            if enabled:
                # Reject enabling office mode with an invalid stored endpoint.
                validate_office_changes({'office_host': host})
            old = {key: getattr(profile, key) for key in checked}
            for key, value in checked.items():
                setattr(profile, key, value)
            try:
                self._core.save()
            except Exception:
                for key, value in old.items():
                    setattr(profile, key, value)
                raise RuntimeError('network setting unavailable') from None
            return {'office_mode': profile.office_mode,
                    'office_host': _display_office_host(profile.office_host)}
