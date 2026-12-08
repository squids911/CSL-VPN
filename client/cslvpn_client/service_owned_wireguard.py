"""Crash-safe ownership orchestration for the service WireGuard backend.

No platform calls are made here. An injected platform adapter must use only
trusted executable paths, protected config storage, and bounded operations.
A durable journal is retained until both service and config are gone.
"""
from __future__ import annotations

from dataclasses import dataclass

from .service_tunnels import PermanentTunnelError, TemporaryTunnelError, TunnelCleanupRequired
from .service_wireguard import safe_wireguard_config


@dataclass(frozen=True)
class OwnedTunnel:
    name: str


class OwnedWireGuardDriver:
    supported_protocols = frozenset(('wireguard',))

    def __init__(self, journal, platform, profile, *, check_access=None, heartbeat=None):
        self._journal = journal
        self._platform = platform
        self._profile = profile
        self._check_access = check_access
        self._heartbeat = heartbeat

    def recover(self):
        """Before starting any workers, remove only durably journaled objects.

        A partial failure leaves the record for the next start and prevents
        the service from accepting requests or creating additional tunnels.
        """
        for slug, name in self._journal.entries().items():
            self._cleanup(slug, name)

    def _cleanup(self, slug, name):
        if self._journal.entries().get(slug) != name:
            raise RuntimeError('tunnel ownership mismatch')
        # Delete config only once the service is certainly gone; never release
        # an ownership intent before all OS artifacts have been removed.
        self._platform.uninstall(name)
        self._platform.remove_config(name)
        self._journal.release(slug, name)

    def connect(self, slug, cancel):
        try:
            profile = self._profile(slug)
            if not profile.enrolled or profile.protocol != 'wireguard':
                raise ValueError('unsupported or unavailable protocol')
            config = safe_wireguard_config(profile.configs['wireguard']['config'],
                vpn_ip=profile.vpn_ip, network_cidr=profile.network_cidr,
                office_mode=profile.office_mode, office_host=profile.office_host)
        except (KeyError, TypeError, ValueError):
            raise PermanentTunnelError('invalid WireGuard profile') from None
        if cancel.is_set():
            raise TemporaryTunnelError('connection cancelled')
        if self._check_access is not None:
            self._check_access(slug)
        if cancel.is_set():
            raise TemporaryTunnelError('connection cancelled')
        # Availability must be an actual SCM query, not a name-prefix check.
        name = self._journal.reserve(slug, available=self._platform.available)
        handle = OwnedTunnel(name)
        try:
            if cancel.is_set():
                raise TemporaryTunnelError('connection cancelled')
            self._platform.install(name, config)
            return handle
        except Exception as exc:
            try:
                self._cleanup(slug, name)
            except Exception:
                raise TunnelCleanupRequired(handle, retry=isinstance(exc, TemporaryTunnelError)) from None
            if isinstance(exc, TemporaryTunnelError):
                raise
            raise PermanentTunnelError('WireGuard installation failed') from None

    def disconnect(self, slug, handle):
        if not isinstance(handle, OwnedTunnel):
            raise ValueError('invalid tunnel handle')
        self._cleanup(slug, handle.name)

    def alive(self, slug, handle):
        if not isinstance(handle, OwnedTunnel) or self._journal.entries().get(slug) != handle.name:
            raise RuntimeError('tunnel ownership mismatch')
        running = self._platform.alive(handle.name)
        if running and self._heartbeat is not None:
            self._heartbeat(slug)
        return running
