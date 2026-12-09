"""Bounded asynchronous RAS dial primitives; not yet enabled in the service.

The owner must retain each session until close() succeeds. In particular, a
nonzero RasDial result can still return a live handle and must be hung up.
Neither credentials nor Windows error text appear in exceptions or commands.
"""
from __future__ import annotations

import ctypes as c
import threading
import time
from ctypes import wintypes as w

from .service_tunnels import AuthorizationRejected, TemporaryTunnelError
from .service_wireguard_windows import _check_name

# Windows ras.h uses four-byte packing, including pointer-sized callback ID.
class _DialParams(c.Structure):
    _pack_ = 4
    _fields_ = [('size', w.DWORD), ('entry', w.WCHAR * 257),
                ('phone', w.WCHAR * 129), ('callback_number', w.WCHAR * 129),
                ('username', w.WCHAR * 257), ('password', w.WCHAR * 257),
                ('domain', w.WCHAR * 16), ('subentry', w.DWORD),
                ('callback_id', c.c_size_t), ('ifindex', w.DWORD)]


class _Endpoint(c.Structure):
    _pack_ = 4
    _fields_ = [('type', w.DWORD), ('address', c.c_ubyte * 16)]


class _Status(c.Structure):
    _pack_ = 4
    _fields_ = [('size', w.DWORD), ('state', w.DWORD), ('error', w.DWORD),
                ('device_type', w.WCHAR * 17), ('device_name', w.WCHAR * 129),
                ('phone', w.WCHAR * 129), ('local', _Endpoint), ('remote', _Endpoint),
                ('substate', w.DWORD)]


_CONNECTED, _DISCONNECTED, _INVALID_HANDLE = 0x2000, 0x2001, 6
# Explicit account refusal must not trigger automatic retry using cached data.
_AUTH_REJECTED = frozenset((647, 648, 649, 691))


def _dial_failure(code):
    if code in _AUTH_REJECTED: raise AuthorizationRejected('RAS authentication rejected')
    raise TemporaryTunnelError('RAS dial failed')


def _api():
    if not hasattr(c, 'WinDLL'): raise RuntimeError('RAS requires Windows')
    api = c.WinDLL('rasapi32', use_last_error=True)
    api.RasDialW.argtypes = [c.c_void_p, w.LPCWSTR, c.POINTER(_DialParams), w.DWORD,
                            c.c_void_p, c.POINTER(w.HANDLE)]
    api.RasDialW.restype = w.DWORD
    api.RasGetConnectStatusW.argtypes = [w.HANDLE, c.POINTER(_Status)]
    api.RasGetConnectStatusW.restype = w.DWORD
    from .windows_network import RasConn, U32
    api.RasEnumConnectionsW.argtypes = [c.POINTER(RasConn), c.POINTER(U32), c.POINTER(U32)]
    api.RasEnumConnectionsW.restype = w.DWORD
    api.RasHangUpW.argtypes = [w.HANDLE]
    api.RasHangUpW.restype = w.DWORD
    return api


def _credential(value, *, password=False):
    # RAS limits strings in UTF-16 code units, not Unicode code points.
    if (type(value) is not str or not value or '\x00' in value
            or len(value.encode('utf-16-le', errors='strict')) // 2 > 256
            or (password and value == '*' * 16)):
        raise ValueError('invalid RAS credential')
    return value


class RasDialSession:
    """Own a single HRASCONN and its notifier until a confirmed hang-up."""
    def __init__(self, api=None):
        self._api = api if api is not None else _api()
        self._handle = w.HANDLE()
        self._event = threading.Event()
        self._state_lock = threading.Lock()
        self._terminal = None
        self._dial_error = 0
        self._started = False
        # Only a normal native return proves that a NULL output handle really
        # means no handle was returned. An exception crossing the API boundary
        # leaves the dial outcome unknown, even if the output is still NULL.
        self._dial_call_completed = False
        self._hung_up = False
        # ERROR_INVALID_HANDLE can occur immediately after asynchronous
        # RasDial even though a subsequent status query succeeds. Do not use
        # that initial observation as proof that the attempt has ended.
        self._status_observed = False
        # Keep the callable and its captured event alive for the entire handle.
        callback_type = getattr(c, 'WINFUNCTYPE', c.CFUNCTYPE)(w.DWORD, c.c_size_t, w.DWORD,
                          w.HANDLE, w.UINT, w.DWORD, w.DWORD, w.DWORD)
        @callback_type
        def notify(_id, _subentry, _handle, _message, state, error, _extended):
            if error or state in (_CONNECTED, _DISCONNECTED):
                with self._state_lock:
                    self._terminal = (int(state), int(error))
                self._event.set()
            return 1
        self._callback = notify

    def start(self, phonebook, name, username, password):
        if self._started: raise RuntimeError('RAS session already started')
        _check_name(name)
        if type(phonebook) is not str or not phonebook or '\x00' in phonebook:
            raise ValueError('invalid phonebook')
        username, password = _credential(username), _credential(password, password=True)
        params = _DialParams(); params.size = c.sizeof(params)
        params.entry, params.username, params.password = name, username, password
        self._started = True
        try:
            self._dial_error = self._api.RasDialW(None, phonebook, c.byref(params), 2,
                                                   c.cast(self._callback, c.c_void_p), c.byref(self._handle))
            self._dial_call_completed = True
        finally:
            c.memset(c.byref(params), 0, c.sizeof(params))
        # Do not raise here: even on error a non-NULL HRASCONN requires cleanup.
        return self

    def _status(self):
        if not self._handle.value: return None
        value = _Status(); value.size = c.sizeof(value)
        result = self._api.RasGetConnectStatusW(self._handle, c.byref(value))
        if result == _INVALID_HANDLE: return None
        if result: raise OSError(result, 'RAS status unavailable')
        self._status_observed = True
        return (value.state, value.error)

    def wait_connected(self, cancel, timeout=60.0):
        if not self._started or timeout <= 0: raise ValueError('invalid RAS session')
        if not self._dial_call_completed:
            raise TemporaryTunnelError('RAS dial call outcome uncertain')
        end = time.monotonic() + timeout
        while True:
            if cancel.is_set(): raise TemporaryTunnelError('RAS dial cancelled')
            if self._dial_error or not self._handle.value:
                _dial_failure(self._dial_error)
            with self._state_lock:
                terminal = self._terminal
            if terminal and (terminal[1] or terminal[0] == _DISCONNECTED):
                _dial_failure(terminal[1])
            state = self._status()
            # An invalid handle at this point is ambiguous: CI observed it
            # become valid moments later without another RasDial. Wait for a
            # valid status, terminal callback, cancellation or deadline.
            if state is not None and (state[1] or state[0] == _DISCONNECTED):
                _dial_failure(state[1])
            if state is not None and state[0] == _CONNECTED: return
            remaining = end - time.monotonic()
            if remaining <= 0: raise TemporaryTunnelError('RAS dial timed out')
            cancel.wait(min(0.2, remaining))

    def closed(self):
        # An exception during the call may hide a live native operation. A
        # NULL output buffer in that case is not proof that nothing started.
        return (not self._started or self._dial_call_completed) and not bool(self._handle.value)

    def alive(self):
        if self._started and not self._dial_call_completed:
            raise TemporaryTunnelError('RAS dial call outcome uncertain')
        state = self._status()
        return bool(state and state[0] == _CONNECTED and not state[1])

    def _listed(self):
        # Enumeration failure or repeated growth is unknown, never "gone".
        from .windows_network import RasConn, U32
        count, capacity = U32(), 1
        for _ in range(4):
            if capacity > 1024: raise OSError('too many RAS connections')
            connections = (RasConn * capacity)()
            connections[0].size = c.sizeof(RasConn)
            size = U32(c.sizeof(connections))
            result = self._api.RasEnumConnectionsW(connections, c.byref(size), c.byref(count))
            if result == 0:
                if count.value > capacity: raise OSError('invalid RAS enumeration')
                return any(item.handle == self._handle.value for item in connections[:count.value])
            if result != 603: raise OSError(result, 'RAS enumeration unavailable')
            capacity = max(capacity + 1, (size.value + c.sizeof(RasConn) - 1) // c.sizeof(RasConn))
        raise OSError('RAS connections changed repeatedly')

    def close(self, timeout=15.0):
        if timeout <= 0: raise ValueError('invalid RAS timeout')
        if self._started and not self._dial_call_completed:
            # We cannot establish that the operation ended or that any output
            # handle is complete. Retain ownership and require recovery.
            raise TemporaryTunnelError('RAS dial call outcome uncertain')
        if not self._handle.value: return
        deadline = time.monotonic() + timeout
        # A CI-observed Windows RAS race: calling RasHangUp while a just
        # returned handle is not yet observable coincided with 633/668.
        # Give startup a short bounded chance to become observable, while the
        # caller's cancellation remains requested. This is not evidence of
        # cleanup and does not wait indefinitely or skip the required hang-up.
        # Reserve at least half the supplied timeout for the actual hang-up.
        grace_end = min(deadline, time.monotonic() + min(0.5, timeout / 2))
        while not self._hung_up and not self._status_observed:
            try:
                if self._status() is not None: break
            except OSError:
                break  # unknown status must not prevent a hang-up attempt
            with self._state_lock:
                terminal = self._terminal
            if terminal and (terminal[1] or terminal[0] == _DISCONNECTED): break
            remaining = grace_end - time.monotonic()
            if remaining <= 0: break
            time.sleep(min(0.02, remaining))
        while not self._hung_up:
            # During asynchronous startup a 668/invalid result can precede a
            # valid status. Retry, retaining the handle; do not infer absence
            # from the failed observation or from enumeration alone.
            try: self._status()
            except OSError: pass  # still attempt cancellation
            result = self._api.RasHangUpW(self._handle)
            if result == 0:
                self._hung_up = True
                break
            if result not in (_INVALID_HANDLE, 668):
                raise OSError(result, 'RAS hang-up failed')
            if self._status() is None and self._status_observed and not self._listed():
                self._handle = w.HANDLE()
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TemporaryTunnelError('RAS hang-up state uncertain')
            time.sleep(min(0.05, remaining))
        while True:
            status = self._status()
            if status is None and self._status_observed:
                self._handle = w.HANDLE()
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TemporaryTunnelError('RAS hang-up completion uncertain')
            time.sleep(min(0.05, remaining))
