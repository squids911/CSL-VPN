"""Read-only real HOME service IPC check; no VPN configuration or secrets logged.

Only `status` and `app_snapshot` are queried. Counts describe service-reported
lifecycle states, not fresh WireGuard handshakes, network routes or traffic.
"""
from __future__ import annotations

import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import query_application_snapshot, query_status

_STATES = frozenset(('idle', 'connecting', 'connected', 'disconnecting', 'cleanup', 'retrying', 'blocked', 'error'))


def summarize(status_query, snapshot_query):
    """Return fixed states and counts; never return raw service data."""
    status = status_query()
    if type(status) is not dict or status.get('service') != 'running':
        raise ValueError('invalid status')
    capabilities = status.get('capabilities')
    if type(capabilities) is not list or 'app_snapshot' not in capabilities:
        raise ValueError('snapshot not available')
    snapshot = snapshot_query()
    if type(snapshot) is not dict or type(snapshot.get('networks')) is not list:
        raise ValueError('invalid snapshot')
    networks = snapshot['networks']
    if len(networks) > 8:
        raise ValueError('invalid network count')
    counts = Counter()
    for network in networks:
        if type(network) is not dict:
            raise ValueError('invalid network')
        tunnel = network.get('tunnel')
        state = tunnel.get('state') if type(tunnel) is dict else None
        counts[state if type(state) is str and state in _STATES else 'unknown'] += 1
    return len(networks), tuple((state, counts[state]) for state in sorted(counts)), snapshot.get('truncated') is True


def main():
    if os.name != 'nt':
        print('::error::HOME live service check requires Windows', flush=True)
        return 1
    try:
        count, states, truncated = summarize(query_status, query_application_snapshot)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, TimeoutError):
        # Don't print error details: they can contain local data. Failure can be
        # permissions, protocol mismatch or unavailability, not a VPN diagnosis.
        print('::error::HOME live service IPC unavailable or read denied', flush=True)
        return 1
    state_text = ','.join(f'{name}:{n}' for name, n in states) or 'none'
    print(f'::notice::HOME live IPC verified: networks_shown={count}; states={state_text}; truncated={str(truncated).lower()}', flush=True)
    print('Service lifecycle only; handshake, route and traffic were not checked.', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
