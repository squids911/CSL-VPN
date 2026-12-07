"""Disposable GitHub-hosted Windows CI only: RasHangUp in error callback.

This is an experiment, NOT an immediate-cancellation test, release gate, or
proof of safe RAS cleanup. It uses fake credentials and a random all-user
phonebook entry; no server or successful handshake is expected. An unresolved
profile is deliberately left for destruction of the entire disposable CI VM.
Never run on a workstation or production server.
"""
import os
import sys

if (os.name != 'nt' or os.environ.get('GITHUB_ACTIONS') != 'true'
        or os.environ.get('CSL_RAS_DISPOSABLE_CI') != '1'):
    raise SystemExit('requires disposable GitHub-hosted Windows CI')

import ctypes as c
import subprocess
from pathlib import Path
import secrets
import threading
import time

if '--system' in sys.argv:
    # Refuse to silently call an interactive-user experiment a SYSTEM test.
    identity = subprocess.run(['whoami.exe', '/user'], capture_output=True, timeout=10, check=True)
    if b'S-1-5-18' not in identity.stdout:
        raise RuntimeError('diagnostic did not run as LocalSystem')
    print('DIAGNOSTIC context: LocalSystem', flush=True)
else:
    print('DIAGNOSTIC context: runner user', flush=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_l2tp_config import L2tpConfig
from cslvpn_client.service_l2tp_windows import WindowsL2tpProfiles
from cslvpn_client.service_ras_dial import RasDialSession, _Status

name = 'cslv-' + secrets.token_hex(10)
platform = WindowsL2tpProfiles()
config = L2tpConfig('127.0.0.1', 'CI-fake-user', 'CI-fake-password',
                    'CI-fake-psk', ('198.18.81.0/24',))
if not platform.available(name):
    raise RuntimeError('random CI RAS profile collision')
platform.create(name, config)
session = RasDialSession()
original_callback = session._callback
lock = threading.Lock()
done = threading.Event()
info = {'armed': True, 'count': 0, 'error': 0, 'handle': None, 'hangup': None}


@type(original_callback)
def callback(identifier, subentry, handle, message, state, error, extended):
    with lock:
        info['count'] += 1
        if error:
            info['error'] = int(error)
            info['handle'] = handle
            if info['armed'] and handle:
                # Microsoft permits this in RasDialFunc2. Its processing is
                # asynchronous and continues after this callback returns.
                info['hangup'] = int(session._api.RasHangUpW(handle))
    result = original_callback(identifier, subentry, handle, message, state, error, extended)
    if error:
        done.set()
    return result


session._callback = callback
session.start(str(platform.phonebook), name, config.username, config.password)
terminal = done.wait(25)
if terminal:
    # The event is set inside the callback: do NOT treat it as a barrier that
    # proves the callback has returned. Waiting here is only for observation.
    time.sleep(3.5)
    with lock:
        values = dict(info)
    status = _Status(); status.size = c.sizeof(status)
    raw_status = int(session._api.RasGetConnectStatusW(session._handle, c.byref(status))) if session._handle.value else -1
    print('DIAGNOSTIC callback count:', values['count'])
    print('DIAGNOSTIC callback error:', values['error'])
    print('DIAGNOSTIC callback handle matches returned handle:', values['handle'] == session._handle.value)
    print('DIAGNOSTIC hangup from callback:', values['hangup'])
    print('DIAGNOSTIC status after callback:', raw_status)
else:
    # Disable callback hang-up before trying to cancel from the calling thread.
    with lock:
        info['armed'] = False
    try:
        session.close(timeout=15)
        print('DIAGNOSTIC no terminal callback; ordinary cancellation returned')
    except Exception:
        print('DIAGNOSTIC no terminal callback; ordinary cancellation uncertain')
print('DIAGNOSTIC ONLY: no proof of cleanup or VPN traffic; CI VM will be discarded')
