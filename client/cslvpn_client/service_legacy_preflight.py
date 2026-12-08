"""Inactive, side-effect-free preflight for a captured legacy candidate.

Not a migration, trust decision, administrator-consent mechanism or permission
for Setup to bypass its existing ACL gate. This checks only basic structural
and current-protocol constraints. It does not authenticate the file, server,
network membership, peer identity or office address. It never starts a tunnel,
contacts a server, writes a profile or emits the candidate's contents.
"""
from urllib.parse import urlsplit

from .service_app import MAX_NETWORKS
from .service_legacy_migration import LegacyCandidate
from .service_l2tp_config import parse_l2tp_config
from .service_sstp_config import parse_sstp_config
from .service_wireguard import _endpoint, safe_wireguard_config


def _server_url(value):
    if (type(value) is not str or not value or len(value) > 512 or not value.isascii()
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value)
            or '\\' in value or '%' in value):
        raise ValueError('invalid server URL')
    try:
        parts = urlsplit(value)
        if (parts.scheme != 'https' or not parts.netloc or parts.username is not None
                or parts.password is not None or parts.path not in ('', '/')
                or parts.query or parts.fragment or not parts.hostname):
            raise ValueError()
        host, port = parts.hostname, parts.port
        endpoint = f'[{host}]:{port or 443}' if ':' in host else f'{host}:{port or 443}'
        _endpoint(endpoint)
        if port == 0: raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('invalid server URL') from None


def preflight_candidate(candidate: LegacyCandidate, *, expected_server: str) -> None:
    """Check server and currently selected protocols, without trusting them.

    `expected_server` must originate independently, not be copied from the
    untrusted candidate. Equality is exact, not URL normalization or a suffix
    check. Even with matching values the caller must separately authenticate
    server, peers, network identity and the exact source snapshot. Inactive
    protocol configurations are not validated and this function cannot grant
    consent or approve a write.
    """
    if type(candidate) is not LegacyCandidate:
        raise ValueError('invalid legacy candidate')
    try:
        _server_url(expected_server)
        state = candidate.copy_state()
        _server_url(state.server)
        if state.server != expected_server or len(state.networks) > MAX_NETWORKS:
            raise ValueError()
        for profile in state.networks.values():
            if not profile.enrolled:
                # A partly populated enrollment must not silently become a
                # new or empty network on migration.
                if profile.member_id is not None or profile.agent_token or profile.configs:
                    raise ValueError()
                continue
            if profile.protocol == 'wireguard':
                safe_wireguard_config(profile.configs['wireguard']['config'],
                    vpn_ip=profile.vpn_ip, network_cidr=profile.network_cidr,
                    office_mode=profile.office_mode, office_host=profile.office_host)
            elif profile.protocol in ('l2tp-ipsec', 'softether-l2tp'):
                parse_l2tp_config(profile)
            elif profile.protocol == 'softether-sstp':
                parse_sstp_config(profile)
            else:
                raise ValueError()
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
        # Avoid echoing URLs, credentials, configuration or JSON into logs.
        raise ValueError('legacy candidate preflight failed') from None
