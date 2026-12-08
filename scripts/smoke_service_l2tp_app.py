"""CI only: actual SCM-hosted RAS attempts, no server or successful handshake."""
import sys
import time
import winreg
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import query_status, query_application_snapshot, set_service_tunnel_desired

KEY = r'SOFTWARE\CSL\VPN-Service\L2tpApplicationCIOnly'

def wait(predicate, seconds=160):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            value = predicate()
            if value: return value
        except (OSError, FileNotFoundError):
            pass
        time.sleep(.2)
    raise AssertionError('L2TP service operation timed out')


def attempted(slug):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        return winreg.QueryValueEx(key, 'Attempt-' + slug)[0] == 1


def statuses():
    return {n['slug']: n['tunnel'] for n in query_application_snapshot()['networks']}

assert 'set_tunnel_desired' in query_status()['capabilities']
# All enabled networks must attempt an actual RAS dial, not just a fake driver.
wait(lambda: attempted('native'))
wait(lambda: attempted('soft'))
wait(lambda: attempted('sstp'))
def sstp_tcp_reached():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        return winreg.QueryValueEx(key, 'SstpTcpReached')[0] == 1
try:
    wait(sstp_tcp_reached)
except AssertionError:
    # Only report finite states, never profile data or exception messages.
    # A timeout may mean RAS failed before TCP or is still connecting.
    try:
        current = statuses()
        allowed = {'idle', 'connecting', 'connected', 'disconnecting', 'blocked', 'error', 'retrying'}
        for slug in ('native', 'soft', 'sstp'):
            value = current.get(slug, {}).get('state')
            print('CI tunnel state:', slug, value if value in allowed else 'unknown', flush=True)
    except Exception:
        print('CI tunnel state: unavailable', flush=True)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            for field in ('SstpRasReason', 'SstpRasHandle', 'SstpRasRawStatus', 'SstpRasDialError',
                          'SstpRasCallbackState', 'SstpRasCallbackError',
                          'SstpRasStatusState', 'SstpRasStatusError'):
                try: print('CI RAS:', field, winreg.QueryValueEx(key, field)[0], flush=True)
                except FileNotFoundError: pass
    except OSError:
        print('CI RAS: unavailable', flush=True)
    raise
for slug in ('native', 'soft', 'sstp'):
    assert set_service_tunnel_desired(slug, False)['desired'] is False
wait(lambda: all(statuses()[slug] == {'state': 'idle', 'desired': False} for slug in ('native', 'soft', 'sstp')))
print('L2TP and SSTP auto-started; SSTP reached loopback TCP 4443; IPC disconnect: OK (no VPN handshake)')
