"""L2TP ownership orchestration; platform recovery must be proven before use.

The injected platform is responsible for verifying OS object ownership,
terminating both in-flight and established calls, and refusing uncertain
cleanup. Nothing here assumes that a name prefix alone proves ownership.
"""
from dataclasses import dataclass

from .service_l2tp_config import parse_l2tp_config
from .service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError, TunnelCleanupRequired


@dataclass(frozen=True)
class OwnedL2tp:
    name: str
    session: object = None


class OwnedL2tpDriver:
    def __init__(self, journal, platform, profile, *, check_access=None, heartbeat=None):
        self._journal, self._platform, self._profile = journal, platform, profile
        self._check_access, self._heartbeat = check_access, heartbeat

    def recover(self):
        # This must finish before IPC and worker threads are available.
        for slug, name in self._journal.entries().items():
            self._cleanup(slug, OwnedL2tp(name))

    def _cleanup(self, slug, handle):
        if not isinstance(handle, OwnedL2tp) or self._journal.entries().get(slug) != handle.name:
            raise RuntimeError('L2TP ownership mismatch')
        # Recovery without a session must itself discover all possible calls;
        # a failed or uncertain stop must leave the journal and profile intact.
        self._platform.stop(handle.name, handle.session)
        self._platform.remove(handle.name)
        self._journal.release(slug, handle.name)

    def connect(self, slug, cancel):
        try:
            config = parse_l2tp_config(self._profile(slug))
        except (KeyError, TypeError, ValueError):
            raise PermanentTunnelError('invalid L2TP profile') from None
        if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
        if self._check_access is not None: self._check_access(slug)
        if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
        name = self._journal.reserve(slug, available=self._platform.available)
        handle = OwnedL2tp(name)
        try:
            if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
            self._platform.create(name, config)
            if cancel.is_set(): raise TemporaryTunnelError('connection cancelled')
            session = self._platform.new_session()
            handle = OwnedL2tp(name, session)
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

    def disconnect(self, slug, handle):
        self._cleanup(slug, handle)

    def alive(self, slug, handle):
        if (not isinstance(handle, OwnedL2tp) or handle.session is None
                or self._journal.entries().get(slug) != handle.name):
            raise RuntimeError('L2TP ownership mismatch')
        alive = handle.session.alive()
        if alive and self._heartbeat is not None: self._heartbeat(slug)
        return alive
