"""Experimental OpenVPN service lifecycle, platform injected, NOT enabled.

No Windows adapter exists yet. The platform must prove its executable identity,
protect its management secret, authenticate the TCP peer before sending secrets,
retain every side effect even on failure, and independently prove complete
cleanup. In particular, zero Job Object accounting by itself is NOT sufficient.
A crash with any journal intent deliberately blocks startup and requires a
separate recovery procedure; no production reset procedure exists yet.
"""
from dataclasses import dataclass, field

from .service_openvpn_config import parse_openvpn_config, render_openvpn_config
from .service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError, TunnelCleanupRequired


@dataclass(frozen=True)
class OwnedOpenVpn:
    name: str
    # Session can hold credentials; never include it in logs/exceptions.
    session: object = field(repr=False)


class OwnedOpenVpnDriver:
    """Lifecycle using durable ownership and a separately reviewed platform.

    platform.new(name) is *pure*, creates no OS artifacts, and returns an
    initially empty session. Every subsequent operation must update that same
    session before/while acquiring any OS resource, including on failure.
    platform.cleanup(session) returns True only if all owned processes, their
    effects, protected secrets/config and transient files are proven gone.
    This contract is deliberately stronger than the current Job Object helper.
    """
    supported_protocols = frozenset(('softether-openvpn',))

    def __init__(self, journal, platform, profile, *, check_access=None, heartbeat=None):
        self._journal, self._platform, self._profile = journal, platform, profile
        self._check_access, self._heartbeat = check_access, heartbeat

    def recover(self):
        # A process may still be creating/terminating when the old owner dies.
        # Neither a missing PID nor an empty job enumeration proves cleanup.
        if self._journal.entries():
            raise RuntimeError('OpenVPN ownership requires independent recovery')

    def _cleanup(self, slug, handle):
        if not isinstance(handle, OwnedOpenVpn) or self._journal.entries().get(slug) != handle.name:
            raise RuntimeError('OpenVPN ownership mismatch')
        if self._platform.cleanup(handle.session) is not True:
            raise RuntimeError('OpenVPN cleanup not proven')
        self._journal.release(slug, handle.name)

    def connect(self, slug, cancel):
        try:
            config = parse_openvpn_config(self._profile(slug))
            text = render_openvpn_config(config, management_credentials=True)
        except (KeyError, TypeError, ValueError):
            raise PermanentTunnelError('invalid OpenVPN profile') from None
        if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
        if self._check_access is not None: self._check_access(slug)
        if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
        name = self._journal.reserve(slug, available=self._platform.available)
        try:
            session = self._platform.new(name)  # pure: no side effects
        except Exception:
            self._journal.release(slug, name)
            raise PermanentTunnelError('OpenVPN session unavailable') from None
        handle = OwnedOpenVpn(name, session)
        try:
            if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
            self._platform.prepare(session, text)  # no username/password in text
            if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
            self._platform.start(session, config.login, config.password)
            session.wait_connected(cancel)
            return handle
        except Exception as exc:
            try:
                self._cleanup(slug, handle)
            except Exception:
                raise TunnelCleanupRequired(handle, retry=isinstance(exc, TemporaryTunnelError)) from None
            if isinstance(exc, AuthorizationRejected):
                raise AuthorizationRejected('OpenVPN authentication rejected') from None
            if isinstance(exc, TemporaryTunnelError):
                raise TemporaryTunnelError('OpenVPN connection unavailable') from None
            raise PermanentTunnelError('OpenVPN connection failed') from None

    def disconnect(self, slug, handle):
        self._cleanup(slug, handle)

    def alive(self, slug, handle):
        if not isinstance(handle, OwnedOpenVpn) or self._journal.entries().get(slug) != handle.name:
            raise RuntimeError('OpenVPN ownership mismatch')
        # Process running or management socket open is NOT enough. This is
        # management-reported CONNECTED, still not proof of passing traffic.
        connected = handle.session.connected()
        if type(connected) is not bool: raise RuntimeError('invalid OpenVPN state')
        if connected and self._heartbeat is not None: self._heartbeat(slug)
        return connected
