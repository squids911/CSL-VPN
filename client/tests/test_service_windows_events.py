import ctypes as c

import pytest

from cslvpn_client.service_windows_events import WindowsChangeHints, _RETAINED


class Function:
    def __init__(self, implementation):
        self.implementation = implementation
    def __call__(self, *args):
        return self.implementation(*args)


class FakeApis:
    def __init__(self, fail_registration=None):
        self.callbacks = []
        self.cancelled = []
        self.fail_registration = fail_registration
        self.fail_unregister = set()
        self.next_handle = 1
        self.NotifyIpInterfaceChange = Function(self.register_network)
        self.NotifyUnicastIpAddressChange = Function(self.register_network)
        self.NotifyRouteChange2 = Function(self.register_network)
        self.CancelMibChangeNotify2 = Function(self.unregister)
        self.PowerRegisterSuspendResumeNotification = Function(self.register_power)
        self.PowerUnregisterSuspendResumeNotification = Function(self.unregister)
    def new_handle(self, out):
        value = self.next_handle
        self.next_handle += 1
        if value == self.fail_registration:
            return 5
        c.cast(out, c.POINTER(c.c_void_p))[0] = value
        return 0
    def register_network(self, family, callback, context, initial, out):
        assert (family, context, initial) == (0, None, 0)
        self.callbacks.append(callback)
        return self.new_handle(out)
    def register_power(self, flags, params, out):
        assert flags == 2 and params
        return self.new_handle(out)
    def unregister(self, handle):
        self.cancelled.append(handle.value)
        return 5 if handle.value in self.fail_unregister else 0


def create(api):
    return WindowsChangeHints(_ip=api, _power=api, _callback_type=c.CFUNCTYPE)


def test_callbacks_coalesce_hints_and_close_all_handles():
    api = FakeApis()
    monitor = create(api)
    api.callbacks[0](None, None, 3)
    assert monitor.take() == frozenset()
    api.callbacks[1](None, None, 1)
    api.callbacks[2](None, None, 2)
    monitor._power_callback(None, 4, None)
    monitor._power_callback(None, 18, None)
    monitor._power_callback(None, 7, None)
    assert monitor.take() == {'network', 'resume'}
    assert monitor.take() == frozenset()
    monitor.close()
    monitor.close()
    assert api.cancelled == [4, 3, 2, 1]


def test_partial_registration_cleanup_and_failed_cleanup_retains_callback():
    api = FakeApis(fail_registration=3)
    with pytest.raises(OSError):
        create(api)
    assert api.cancelled == [2, 1]
    api = FakeApis()
    monitor = create(api)
    api.fail_unregister.add(2)
    with pytest.raises(RuntimeError):
        monitor.close()
    assert monitor in _RETAINED
    assert api.cancelled == [4, 3, 2, 1]
    api.fail_unregister.clear()
    monitor.close()
    assert monitor not in _RETAINED
    assert api.cancelled[-1] == 2
