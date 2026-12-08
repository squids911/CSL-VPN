"""Experimental, observation-only Windows network and power notifications.

These are hints, *not* proof of a physical-network change or VPN failure.
Notifications include the VPN adapter itself; consumers must independently
exclude it and debounce verified physical-network snapshots before acting.
There is deliberately no connection to the production service or recovery.
Callbacks are kept alive until unregistration succeeds. Never close from a
notification callback, or while holding a lock a callback needs.
"""
from __future__ import annotations

import ctypes as c
import threading

# If native unregistration fails, keep the callback code and handles alive.
# Process shutdown remains the only safe fallback for these leaked resources.
_RETAINED = []


class WindowsChangeHints:
    def __init__(self, *, _ip=None, _power=None, _callback_type=None):
        if _ip is None or _power is None or _callback_type is None:
            if not hasattr(c, 'WinDLL'):
                raise RuntimeError('Windows notifications unavailable')
            _ip = c.WinDLL('iphlpapi', use_last_error=True)
            _power = c.WinDLL('powrprof', use_last_error=True)
            _callback_type = c.WINFUNCTYPE
        self._ip, self._power = _ip, _power
        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._pending = set()
        self._handles = []
        self._network_callback = _callback_type(None, c.c_void_p, c.c_void_p, c.c_int)(self._network)
        self._power_callback = _callback_type(c.c_uint32, c.c_void_p, c.c_uint32, c.c_void_p)(self._power_event)

        class Subscribe(c.Structure):
            _fields_ = [('callback', type(self._power_callback)), ('context', c.c_void_p)]
        self._subscribe = Subscribe(self._power_callback, None)
        # Exact Win32 types: ADDRESS_FAMILY is USHORT, BOOLEAN is BYTE.
        for name in ('NotifyIpInterfaceChange', 'NotifyUnicastIpAddressChange', 'NotifyRouteChange2'):
            f = getattr(_ip, name)
            f.argtypes = [c.c_ushort, type(self._network_callback), c.c_void_p,
                          c.c_ubyte, c.POINTER(c.c_void_p)]
            f.restype = c.c_uint32
        _ip.CancelMibChangeNotify2.argtypes = [c.c_void_p]
        _ip.CancelMibChangeNotify2.restype = c.c_uint32
        _power.PowerRegisterSuspendResumeNotification.argtypes = [c.c_uint32, c.c_void_p,
                                                                   c.POINTER(c.c_void_p)]
        _power.PowerRegisterSuspendResumeNotification.restype = c.c_uint32
        _power.PowerUnregisterSuspendResumeNotification.argtypes = [c.c_void_p]
        _power.PowerUnregisterSuspendResumeNotification.restype = c.c_uint32
        try:
            for name in ('NotifyIpInterfaceChange', 'NotifyUnicastIpAddressChange', 'NotifyRouteChange2'):
                handle = c.c_void_p()
                error = getattr(_ip, name)(0, self._network_callback, None, 0, c.byref(handle))
                if error or not handle.value:
                    raise OSError('network notification registration failed')
                self._handles.append(('network', handle))
            handle = c.c_void_p()
            error = _power.PowerRegisterSuspendResumeNotification(2, c.byref(self._subscribe), c.byref(handle))
            if error or not handle.value:
                raise OSError('power notification registration failed')
            self._handles.append(('power', handle))
        except BaseException:
            try:
                self.close()
            except Exception:
                pass
            raise

    def _network(self, _context, _row, notification_type):
        # Initial notification (3) isn't a change. We didn't request one, but
        # ignore it defensively; details/addresses are intentionally not stored.
        if notification_type == 3:
            return
        try:
            with self._lock:
                self._pending.add('network')
        except BaseException:
            pass  # Never unwind through a native callback.

    def _power_event(self, _context, event_type, _setting):
        # PBT_APMRESUMESUSPEND = 7; PBT_APMRESUMEAUTOMATIC = 18.
        if event_type in (7, 18):
            try:
                with self._lock:
                    self._pending.add('resume')
            except BaseException:
                pass
        return 0

    def take(self):
        """Atomically return and clear coalesced hints; not a readiness signal."""
        with self._lock:
            result = frozenset(self._pending)
            self._pending.clear()
            return result

    def close(self):
        """Unregister outside callbacks; raise and retain on any failure."""
        with self._close_lock:
            failures = []
            remaining = []
            for kind, handle in reversed(self._handles):
                try:
                    error = (self._power.PowerUnregisterSuspendResumeNotification(handle)
                             if kind == 'power' else self._ip.CancelMibChangeNotify2(handle))
                except BaseException:
                    error = 1
                if error:
                    remaining.append((kind, handle))
                    failures.append(kind)
            self._handles = list(reversed(remaining))
            if failures:
                if self not in _RETAINED:
                    _RETAINED.append(self)
                raise RuntimeError('Windows notification cleanup failed')
            if self in _RETAINED:
                _RETAINED.remove(self)
