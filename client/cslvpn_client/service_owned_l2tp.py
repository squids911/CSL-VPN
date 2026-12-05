"""Fail-closed RAS lifecycle model; not wired to the installed service.

The platform must expose secure, identity-bound profile operations and retain a
live dial session until close is proven. On a crash in the dialing phase this
model intentionally blocks recovery: active enumeration does not see pending
RAS calls. An independently proven boot/attempt recovery mechanism is needed.
"""
from dataclasses import dataclass

from .service_l2tp_config import parse_l2tp_config
from .service_ras_journal import recovery_action
from .service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError, TunnelCleanupRequired


@dataclass(frozen=True)
class OwnedL2tp:
    name: str
    session: object = None


class OwnedL2tpDriver:
    def __init__(self, journal, platform, profile, *, check_access=None, heartbeat=None,
                 parser=parse_l2tp_config):
        self._journal, self._platform, self._profile = journal, platform, profile
        self._check_access, self._heartbeat, self._parser = check_access, heartbeat, parser

    def recover(self):
        for slug, record in self._journal.entries().items():
            self._cleanup(slug, OwnedL2tp(record['name']))

    def _cleanup(self, slug, handle):
        if not isinstance(handle, OwnedL2tp): raise RuntimeError('L2TP ownership mismatch')
        record = self._journal.entries().get(slug)
        if record is None or record['name'] != handle.name: raise RuntimeError('L2TP ownership mismatch')
        if record['phase'] == 'dialing':
            if handle.session is None: raise RuntimeError('RAS dial outcome unknown after restart')
            self._platform.stop(handle.name, handle.session)
            self._journal.stopped(slug, handle.name,
                                  verified_closed=lambda _name, _guid: handle.session.closed())
            record = self._journal.entries()[slug]
        guid = self._platform.identity(handle.name)  # unknown must raise, never return None
        action = recovery_action(record, present=guid is not None, guid=guid)
        if action == 'block': raise RuntimeError('RAS profile ownership uncertain')
        if action == 'remove': self._platform.remove_owned(handle.name, record['guid'])
        self._journal.release_if_absent(slug, handle.name,
                                        absent=lambda name: self._platform.identity(name) is None)

    def connect(self, slug, cancel):
        try:
            config = self._parser(self._profile(slug))
        except (KeyError, TypeError, ValueError):
            raise PermanentTunnelError('invalid L2TP profile') from None
        if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
        if self._check_access is not None: self._check_access(slug)
        if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
        name = self._journal.reserve(slug, available=self._platform.available)
        handle = OwnedL2tp(name)
        try:
            if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
            self._journal.begin_create(slug, name)
            self._platform.create(name, config)
            identity = self._platform.identity(name)
            if identity is None: raise RuntimeError('RAS profile creation not confirmed')
            self._journal.created(slug, name, identity)
            if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
            session = self._platform.new_session()
            handle = OwnedL2tp(name, session)
            self._journal.begin_dial(slug, name)
            self._platform.start(session, name, config)
            session.wait_connected(cancel)
            return handle
        except Exception as exc:
            try:
                self._cleanup(slug, handle)
            except Exception:
                raise TunnelCleanupRequired(handle, retry=isinstance(exc, TemporaryTunnelError)) from None
            if isinstance(exc, (TemporaryTunnelError, AuthorizationRejected)): raise
            raise PermanentTunnelError('L2TP connection failed') from None

    def disconnect(self, slug, handle): self._cleanup(slug, handle)

    def alive(self, slug, handle):
        record = self._journal.entries().get(slug)
        if (not isinstance(handle, OwnedL2tp) or handle.session is None or record is None
                or record['name'] != handle.name or record['phase'] != 'dialing'):
            raise RuntimeError('L2TP ownership mismatch')
        alive = handle.session.alive()
        if alive and self._heartbeat is not None: self._heartbeat(slug)
        return alive
