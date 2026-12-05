"""Bounded service-side access checks and heartbeat for WireGuard."""
from .api import ApiError
from .service_runtime import _service_api
from .service_tunnels import AuthorizationRejected, PermanentTunnelError


class TunnelAccess:
    def __init__(self, profile, *, protocol):
        if protocol not in ('wireguard', 'l2tp-ipsec', 'softether-l2tp', 'softether-sstp'):
            raise ValueError('unsupported heartbeat protocol')
        self._profile = profile
        self._protocol = protocol

    def check(self, slug):
        server, profile = self._profile(slug)
        try:
            result = _service_api(server, timeout=5).me(profile.agent_token)
        except ApiError as exc:
            if exc.status in (401, 403, 404):
                raise AuthorizationRejected() from None
            return  # Offline at boot: use the stored, validated configuration.
        if (type(result) is not dict or result.get('member_id') != profile.member_id
                or result.get('vpn_ip') != profile.vpn_ip):
            raise PermanentTunnelError('server profile identity changed')

    def heartbeat(self, slug):
        server, profile = self._profile(slug)
        try:
            _service_api(server, timeout=5).heartbeat(profile.agent_token, profile.member_id, 0, 0,
                                                      protocol=self._protocol)
        except ApiError as exc:
            if exc.status in (401, 403, 404):
                raise AuthorizationRejected() from None
            # A temporary API outage does not prove an active tunnel is down.


class WireGuardAccess(TunnelAccess):
    def __init__(self, profile):
        super().__init__(profile, protocol='wireguard')
