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
hang_gate = threading.Lock()
done = threading.Event()
info = {'armed': True, 'count': 0, 'error': 0, 'handle': None, 'hangup': None,
        'callback_skipped': False, 'caller_hangup': None}
callback_cancel = '--callback-cancel' in sys.argv


@type(original_callback)
def callback(identifier, subentry, handle, message, state, error, extended):
    with lock:
        info['count'] += 1
        if error or callback_cancel:
            info['error'] = int(error)
            info['handle'] = handle
        should_cancel = bool(error or (callback_cancel and info['count'] == 1))
    if should_cancel and handle:
        # Never wait in a callback for an outside RasHangUp: that call itself
        # might be waiting for this callback to return. Skip rather than race.
        if hang_gate.acquire(blocking=False):
            try:
                with lock:
                    armed = info['armed'] and info['caller_hangup'] != 0
                if armed:
                    result = int(session._api.RasHangUpW(handle))
                    with lock:
                        info['hangup'] = result
                        if result == 0: info['armed'] = False
            finally:
                hang_gate.release()
        else:
            with lock: info['callback_skipped'] = True
    result = original_callback(identifier, subentry, handle, message, state, error, extended)
    if error or (callback_cancel and should_cancel):
        done.set()
    return result


session._callback = callback
if '--observe' in sys.argv:
    # Only the calling thread will request hang-up in this experiment.
    with lock: info['armed'] = False
started = time.monotonic()
session.start(str(platform.phonebook), name, config.username, config.password)
if '--observe' in sys.argv:
    print('DIAGNOSTIC scenario: cancellation requested immediately, wait for observable status', flush=True)
    deadline = time.monotonic() + 12
    status_seen = False
    while time.monotonic() < deadline:
        try:
            if session._status() is not None:
                status_seen = True
                break
        except OSError:
            break
        with session._state_lock:
            terminal = session._terminal
        if terminal and terminal[1]: break
        time.sleep(.02)
    print('DIAGNOSTIC status became valid:', status_seen)
    print('DIAGNOSTIC wait duration ms:', int((time.monotonic() - started) * 1000))
    try:
        # Even when unobservable, still attempt hang-up; never assert cleanup.
        session.close(timeout=15)
        print('DIAGNOSTIC close returned; session.closed:', session.closed())
    except Exception:
        print('DIAGNOSTIC close uncertain; session.closed:', session.closed())
elif callback_cancel:
    print('DIAGNOSTIC scenario: cancellation from first callback', flush=True)
    if not done.wait(15):
        # No callback: disarm before any calling-thread cancellation.
        with hang_gate:
            with lock: info['armed'] = False
        try:
            session.close(timeout=15)
            print('DIAGNOSTIC no callback; ordinary cancellation returned')
        except Exception:
            print('DIAGNOSTIC no callback; ordinary cancellation uncertain')
    else:
        # A signalled event is not a callback-return barrier. This is an
        # observation, not authorization to release any production resource.
        time.sleep(3.5)
        status = _Status(); status.size = c.sizeof(status)
        raw_status = int(session._api.RasGetConnectStatusW(session._handle, c.byref(status))) if session._handle.value else -1
        with lock: values = dict(info)
        print('DIAGNOSTIC callback-cancel count:', values['count'])
        print('DIAGNOSTIC callback-cancel error:', values['error'])
        print('DIAGNOSTIC callback-cancel same handle:', values['handle'] == session._handle.value)
        print('DIAGNOSTIC callback-cancel hangup:', values['hangup'])
        print('DIAGNOSTIC callback-cancel status after:', raw_status)
elif '--immediate' in sys.argv:
    print('DIAGNOSTIC scenario: immediate cancellation', flush=True)
    deadline = time.monotonic() + 15
    attempts = 0
    accepted = False
    last_status = -1
    while time.monotonic() < deadline:
        status = _Status(); status.size = c.sizeof(status)
        last_status = int(session._api.RasGetConnectStatusW(session._handle, c.byref(status))) if session._handle.value else -1
        with hang_gate:
            with lock:
                callback_hangup = info['hangup']
            if callback_hangup == 0:
                accepted = True
                break  # never issue a second hang-up after success
            result = int(session._api.RasHangUpW(session._handle)) if session._handle.value else -1
            attempts += 1
            with lock:
                info['caller_hangup'] = result
                if result == 0: info['armed'] = False
            if result == 0:
                accepted = True
                break
            if result not in (6, 668): break
        time.sleep(.05)
    # Diagnostic only: no profile deletion or release of production journals.
    time.sleep(3.5)
    status = _Status(); status.size = c.sizeof(status)
    after_status = int(session._api.RasGetConnectStatusW(session._handle, c.byref(status))) if session._handle.value else -1
    with lock:
        values = dict(info)
    print('DIAGNOSTIC immediate caller hangup count:', attempts)
    print('DIAGNOSTIC immediate caller last hangup:', values['caller_hangup'])
    print('DIAGNOSTIC immediate callback count:', values['count'])
    print('DIAGNOSTIC immediate callback error:', values['error'])
    print('DIAGNOSTIC immediate callback skipped for concurrent call:', values['callback_skipped'])
    print('DIAGNOSTIC immediate callback hangup:', values['hangup'])
    print('DIAGNOSTIC immediate any hangup accepted:', accepted)
    print('DIAGNOSTIC immediate status before/after:', last_status, after_status)
else:
    print('DIAGNOSTIC scenario: delayed cancellation', flush=True)
    terminal = done.wait(25)
    if terminal:
        # This event is set inside the callback, not a callback-return barrier.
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
        # Disable callback hang-up before cancellation by the calling thread.
        with hang_gate:
            with lock: info['armed'] = False
        try:
            session.close(timeout=15)
            print('DIAGNOSTIC no terminal callback; ordinary cancellation returned')
        except Exception:
            print('DIAGNOSTIC no terminal callback; ordinary cancellation uncertain')
print('DIAGNOSTIC ONLY: no proof of cleanup or VPN traffic; CI VM will be discarded')
