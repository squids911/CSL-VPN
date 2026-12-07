"""Experimental auto-endpoint orchestration; not enabled in the service.

Probe is an injected, bounded, cancellation-aware platform component. It must
return 'verified' only for a fresh authenticated handshake by the expected
peer on this freshly created tunnel, 'timeout' only after it actually sent a
probe and reliably observed no handshake, or 'unknown' when observation fails.
No Windows implementation of that contract exists yet. The returned lifecycle
handle stays owned by the existing journal until cleanup completes.
"""
from __future__ import annotations

from .service_owned_wireguard import OwnedTunnel, OwnedWireGuardDriver
from .service_tunnels import (AuthorizationRejected, PermanentTunnelError,
                              TemporaryTunnelError, TunnelCleanupRequired)
from .service_wireguard import _key, auto_wireguard_configs


def _canonical_peer(config):
    # Only consume the already validated canonical configuration; never pass
    # the private key or whole configuration to a handshake observer.
    keys = [line[len('PublicKey = '):] for line in config.splitlines()
            if line.startswith('PublicKey = ')]
    if len(keys) != 1:
        raise ValueError('invalid canonical peer')
    return _key(keys[0])


class AutoOwnedWireGuardDriver(OwnedWireGuardDriver):
    """Select public then office while respecting the existing ownership journal.

    This only covers initial connection. Roaming, network-change detection and
    sleep/resume require additional orchestration; do not enable in production.
    """

    def __init__(self, journal, platform, profile, *, probe, check_access=None, heartbeat=None):
        if not callable(probe):
            raise ValueError('probe unavailable')
        super().__init__(journal, platform, profile, check_access=check_access, heartbeat=heartbeat)
        self._probe = probe

    def _remove_or_hold(self, slug, handle, *, retry):
        try:
            self._cleanup(slug, handle.name)
        except Exception:
            # The controller must retain the handle and refuse another install.
            raise TunnelCleanupRequired(handle, retry=retry) from None

    def connect(self, slug, cancel):
        try:
            profile = self._profile(slug)
            if not profile.enrolled or profile.protocol != 'wireguard':
                raise ValueError('unsupported or unavailable protocol')
            public, office = auto_wireguard_configs(profile.configs['wireguard']['config'],
                vpn_ip=profile.vpn_ip, network_cidr=profile.network_cidr, office_host=profile.office_host)
            peer = _canonical_peer(public)
            if _canonical_peer(office) != peer:
                raise ValueError('candidate peer mismatch')
        except (KeyError, TypeError, ValueError):
            raise PermanentTunnelError('invalid automatic WireGuard profile') from None
        if cancel.is_set():
            raise TemporaryTunnelError('connection cancelled')
        if self._check_access is not None:
            self._check_access(slug)  # explicit authorization denial must propagate
        for config in (public, office):
            if cancel.is_set():
                raise TemporaryTunnelError('connection cancelled')
            name = self._journal.reserve(slug, available=self._platform.available)
            handle = OwnedTunnel(name)
            try:
                if cancel.is_set():
                    raise TemporaryTunnelError('connection cancelled')
                self._platform.install(name, config)
                if cancel.is_set():
                    raise TemporaryTunnelError('connection cancelled')
                outcome = self._probe(name, peer, cancel)
                if cancel.is_set():
                    raise TemporaryTunnelError('connection cancelled')
                if outcome not in ('verified', 'timeout', 'unknown') or type(outcome) is not str:
                    raise PermanentTunnelError('invalid probe result')
                if outcome == 'unknown':
                    raise TemporaryTunnelError('handshake observation unavailable')
                if outcome == 'verified':
                    return handle
                # A timeout is not success; the next candidate may only be
                # installed after this service and config are certainly gone.
                self._remove_or_hold(slug, handle, retry=True)
            except TunnelCleanupRequired:
                raise
            except Exception as exc:
                retry = isinstance(exc, TemporaryTunnelError)
                self._remove_or_hold(slug, handle, retry=retry)
                if isinstance(exc, AuthorizationRejected):
                    raise AuthorizationRejected() from None
                if retry:
                    raise TemporaryTunnelError('automatic WireGuard attempt unavailable') from None
                raise PermanentTunnelError('automatic WireGuard attempt failed') from None
        raise TemporaryTunnelError('no WireGuard endpoint verified')
