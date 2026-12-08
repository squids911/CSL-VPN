"""CI only: actual SCM-hosted RAS attempts, no server or successful handshake."""
import sys
import time
import winreg
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import query_status, query_application_snapshot, set_service_tunnel_desired

KEY = r'SOFTWARE\CSL\VPN-Service\L2tpApplicationCIOnly'
SLUGS = ('native', 'soft', 'sstp')
PHASES = frozenset(('attempt-native', 'attempt-soft', 'attempt-sstp', 'sstp-tcp', 'disconnect'))
RAS_FIELDS = ('SstpRasReason', 'SstpRasHandle', 'SstpRasRawStatus', 'SstpRasDialError',
              'SstpRasCallbackState', 'SstpRasCallbackError', 'SstpRasStatusState', 'SstpRasStatusError')
STATES = frozenset(('idle', 'connecting', 'connected', 'disconnecting', 'blocked', 'error', 'retrying'))


def attempted(slug):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        return winreg.QueryValueEx(key, 'Attempt-' + slug)[0] == 1


def statuses():
    return {n['slug']: n['tunnel'] for n in query_application_snapshot()['networks']}


def report_timeout(phase):
    """Report only an allowlist of states and numeric CI test observations."""
    if phase not in PHASES:
        raise ValueError('invalid CI phase')
    print('::notice::CI L2TP timeout phase:', phase, flush=True)
    try:
        current = statuses()
        for slug in SLUGS:
            value = current.get(slug, {}).get('state')
            print('::notice::CI tunnel state:', slug, value if type(value) is str and value in STATES else 'unknown', flush=True)
    except Exception:
        print('CI tunnel state: unavailable', flush=True)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            for field in ('Attempt-native', 'Attempt-soft', 'Attempt-sstp', 'SstpTcpReached') + RAS_FIELDS:
                try:
                    value, _ = winreg.QueryValueEx(key, field)
                    if type(value) is int and 0 <= value <= 0xffffffff:
                        print('::notice::CI RAS:', field, value, flush=True)
                except OSError:
                    pass
    except OSError:
        print('CI RAS: unavailable', flush=True)


def wait(predicate, phase, seconds=160):
    if phase not in PHASES:
        raise ValueError('invalid CI phase')
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, FileNotFoundError):
            pass
        time.sleep(.2)
    report_timeout(phase)
    raise AssertionError('L2TP service operation timed out: ' + phase)


def sstp_tcp_reached():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        return winreg.QueryValueEx(key, 'SstpTcpReached')[0] == 1


def main():
    assert 'set_tunnel_desired' in query_status()['capabilities']
    # All enabled networks must attempt an actual RAS dial, not just a fake driver.
    for slug in SLUGS:
        wait(lambda: attempted(slug), 'attempt-' + slug)
    wait(sstp_tcp_reached, 'sstp-tcp')
    for slug in SLUGS:
        assert set_service_tunnel_desired(slug, False)['desired'] is False
    wait(lambda: all(statuses()[slug] == {'state': 'idle', 'desired': False} for slug in SLUGS), 'disconnect')
    print('L2TP and SSTP auto-started; SSTP reached loopback TCP 4443; IPC disconnect: OK (no VPN handshake)')


if __name__ == '__main__':
    main()
