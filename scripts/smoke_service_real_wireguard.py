"""Windows CI: real tunnel through service IPC; no remote peer or handshake."""
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import query_application_snapshot, set_service_tunnel_desired


def wait_state(expected):
    end = time.monotonic() + 60
    while time.monotonic() < end:
        item = query_application_snapshot()['networks'][0]['tunnel']
        if item['state'] == expected:
            return
        if item['state'] in ('blocked', 'error'):
            raise AssertionError('real tunnel failed: ' + repr(item))
        time.sleep(.2)
    raise AssertionError('real tunnel state timeout: ' + repr(item))


wait_state('connected')
if '--disconnect' in sys.argv:
    set_service_tunnel_desired('ci', False)
    wait_state('idle')
    set_service_tunnel_desired('ci', True)
    wait_state('connected')
    set_service_tunnel_desired('ci', False)
    wait_state('idle')
print('Real tunnel with service automatic startup and IPC control: OK (no handshake tested)')
