"""Experimental durable enrollment intent; no RPC or network operation yet.

A server may create a device before its reply reaches the client. Blind retries
can lose the only copy of the WireGuard key. This journal is a prerequisite for
reconciliation, not an implementation of enrollment or recovery. It assumes a
single service owner enforced by the core lease. Never store credentials here.
"""
from __future__ import annotations

import json
import secrets
import threading

from .service_preferences import WindowsRegistryBackend
from .service_runtime import valid_network_id, validate_server_url

JOURNAL_PATH = r'SOFTWARE\CSL\VPN-Service\Enrollment'
# Keep clean-profile enrollment intents isolated from pre-existing service state.
CLEAN_JOURNAL_PATH = r'SOFTWARE\CSL\VPN-Service\CleanEnrollment'
JOURNAL_VALUE = 'PendingV1'
MAX_JOURNAL_BYTES = 1024


class EnrollmentPending(RuntimeError):
    """An earlier outcome must be reconciled before another attempt."""


def _validate(record):
    if (type(record) is not dict or set(record) != {'version', 'id', 'server', 'network', 'protocol'}
            or type(record['version']) is not int or record['version'] != 1):
        raise ValueError('invalid enrollment intent')
    job_id = record['id']
    if (type(job_id) is not str or len(job_id) != 32
            or any(ch not in '0123456789abcdef' for ch in job_id)):
        raise ValueError('invalid enrollment intent')
    from .settings import PROTOCOLS
    if (not valid_network_id(record['network']) or type(record['protocol']) is not str
            or record['protocol'] not in {p[0] for p in PROTOCOLS}):
        raise ValueError('invalid enrollment intent')
    if validate_server_url(record['server']) != record['server']:
        raise ValueError('invalid enrollment intent')
    return dict(record)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate enrollment intent field')
        result[key] = value
    return result


def _decode(raw):
    if type(raw) is not bytes or not raw or len(raw) > MAX_JOURNAL_BYTES:
        raise ValueError('invalid enrollment intent')
    try:
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))
        return _validate(obj)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError('invalid enrollment intent') from None


def _encode(record):
    raw = json.dumps(_validate(record), ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(raw) > MAX_JOURNAL_BYTES:
        raise ValueError('invalid enrollment intent')
    return raw


class EnrollmentJournal:
    """One pending attempt, persisted before POST. Call only under core lease.

    Backends must write/delete synchronously and flush before reporting success.
    A failed write may still have changed disk, so every operation re-reads it.
    finish() is an internal commit primitive, NOT a user-facing retry/reset: call
    it only after securely committing and flushing the complete returned profile,
    or after a separately verified recovery protocol. That commit and recovery
    protocol have not been implemented yet.
    """

    def __init__(self, backend):
        self._backend = backend
        self._lock = threading.Lock()
        self.pending()  # validate without modifying a corrupt or future record

    def pending(self):
        with self._lock:
            raw = self._backend.read()
            return None if raw is None else _decode(raw)

    def begin(self, server, network, protocol='wireguard'):
        canonical = validate_server_url(server)
        if not valid_network_id(network):
            raise ValueError('invalid network identifier')
        record = {'version': 1, 'id': secrets.token_hex(16),
                  'server': canonical, 'network': network, 'protocol': protocol}
        raw = _encode(record)
        with self._lock:
            existing = self._backend.read()
            if existing is not None:
                _decode(existing)  # corruption also fails closed
                raise EnrollmentPending('previous enrollment outcome requires recovery')
            self._backend.write(raw)
            return dict(record)

    def finish(self, record):
        checked = _validate(record)
        with self._lock:
            raw = self._backend.read()
            if raw is None or _decode(raw) != checked:
                raise EnrollmentPending('enrollment intent does not match')
            self._backend.delete()


class WindowsEnrollmentBackend(WindowsRegistryBackend):
    """Protected registry value, separate from the profile and old uninstall tree."""

    def __init__(self, path=JOURNAL_PATH):
        super().__init__(path=path)

    def read(self):
        try:
            value, kind = self._winreg.QueryValueEx(self._key, JOURNAL_VALUE)
        except FileNotFoundError:
            return None
        if kind != self._winreg.REG_BINARY:
            raise ValueError('invalid enrollment intent registry value')
        _decode(value)
        return value

    def write(self, raw):
        _decode(raw)
        self._winreg.SetValueEx(self._key, JOURNAL_VALUE, 0, self._winreg.REG_BINARY, raw)
        self._winreg.FlushKey(self._key)

    def delete(self):
        self._winreg.DeleteValue(self._key, JOURNAL_VALUE)
        self._winreg.FlushKey(self._key)


def validate_enrollment_request(slug, protocol, token, email, password):
    """Bound untrusted IPC inputs before writing an intent or sending a request."""
    from .settings import PROTOCOLS
    if not valid_network_id(slug) or type(protocol) is not str or protocol not in {p[0] for p in PROTOCOLS}:
        raise ValueError('invalid enrollment request')
    for value, maximum in ((token, 128), (email, 254), (password, 128)):
        if type(value) is not str or len(value) > maximum or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError('invalid enrollment request')
    return slug, protocol, token, email, password


def profile_from_response(response, slug, protocol):
    """Validate and copy only required server fields; never return to an IPC client."""
    import ipaddress
    import re
    from .settings import NetworkProfile, PROTOCOLS

    known = {key for key, _label in PROTOCOLS}
    # 'wireguard-exit' — дополнительный профиль того же протокола (весь трафик
    # через узел), а не отдельный транспорт; сервер отдаёт его вместе с сетевым.
    config_keys = known | {'wireguard-exit'}
    if type(response) is not dict:
        raise ValueError('invalid enrollment response')
    net = response.get('network')
    if type(net) is not dict or net.get('slug') != slug:
        raise ValueError('invalid enrollment response')
    name, member_id, token = net.get('name'), response.get('member_id'), response.get('agent_token')
    if (type(name) is not str or not name or len(name) > 128
            or type(member_id) is not int or not 0 < member_id < 2 ** 63
            or type(token) is not str or not token or len(token) > 4096):
        raise ValueError('invalid enrollment response')
    try:
        network = ipaddress.ip_network(net.get('cidr'), strict=False)
        vpn_ip = ipaddress.ip_address(response.get('vpn_ip'))
        if vpn_ip not in network:
            raise ValueError('outside network')
    except (ValueError, TypeError):
        raise ValueError('invalid enrollment response') from None
    if response.get('active_protocol') != protocol:
        raise ValueError('invalid enrollment response')
    source = response.get('configs')
    if type(source) is not dict or len(source) > len(config_keys) or any(k not in config_keys for k in source):
        raise ValueError('invalid enrollment response')
    configs = {}
    for key, value in source.items():
        expected = 'wireguard' if key == 'wireguard-exit' else key
        if type(value) is not dict or value.get('protocol') != expected:
            raise ValueError('invalid enrollment response')
        config, filename, description = value.get('config'), value.get('filename', ''), value.get('description', '')
        if (type(config) is not str or not config or len(config) > 256 * 1024
                or type(filename) is not str or len(filename) > 256
                or type(description) is not str or len(description) > 512):
            raise ValueError('invalid enrollment response')
        configs[key] = {'protocol': key, 'config': config, 'filename': filename, 'description': description}
    if protocol not in configs:
        # Retrying an existing registration may not return a private key.
        raise ValueError('requested protocol profile missing')
    if protocol == 'wireguard':
        keys = [match.group(1) for line in configs[protocol]['config'].splitlines()
                if (match := re.fullmatch(r'\s*PrivateKey\s*=\s*(\S+)\s*', line, re.IGNORECASE))]
        if len(keys) != 1 or len(keys[0]) > 128 or keys[0].startswith('<'):
            raise ValueError('wireguard private key missing')
    # Only keep fields consumed by the client. Do not copy arbitrary server data.
    protocol_info = {}
    info = response.get('protocol_info', {})
    if type(info) is not dict:
        raise ValueError('invalid enrollment response')
    for key in configs:
        item = info.get(key, {})
        if type(item) is not dict:
            raise ValueError('invalid enrollment response')
        port = item.get('port')
        if port is not None and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError('invalid enrollment response')
        label, transport = item.get('label', ''), item.get('transport', '')
        if type(label) is not str or len(label) > 128 or type(transport) is not str or len(transport) > 32:
            raise ValueError('invalid enrollment response')
        protocol_info[key] = {'label': label, 'transport': transport, 'port': port,
                              'network_cidr': str(network)}
    # Speed test URLs are not needed for registration. The tunnel integration
    # must validate their destination before using one under LocalSystem.
    return NetworkProfile(slug=slug, name=name, member_id=member_id, agent_token=token,
                          vpn_ip=str(vpn_ip), protocol=protocol, network_cidr=str(network),
                          configs=configs, protocol_info=protocol_info)
