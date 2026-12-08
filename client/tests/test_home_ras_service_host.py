"""Fake SCM exercises identity and status wiring; no Windows service is created."""
import ctypes as c

import pytest

from cslvpn_client import service_host, service_pipe
from cslvpn_client.service_home_ras_plan import make_plan

TEST_ID = '0123456789abcdef0123456789abcdef'


class FakeCall:
    def __init__(self, fn):
        self.fn = fn
        self.argtypes = self.restype = None

    def __call__(self, *args):
        return self.fn(*args)


def fake_dispatch(monkeypatch, test_id):
    names = []
    states = []
    def register(name, callback, context):
        names.append(('register', name))
        return 42
    def report(_handle, status):
        # Layout is seven consecutive uint32 values defined in service_host.
        states.append(c.cast(status, c.POINTER(c.c_uint32))[1])
        return True
    def dispatcher(table):
        names.append(('table', table[0].name))
        assert table[1].name is None
        table[0].main(0, None)
        return True
    class FakeScm:
        RegisterServiceCtrlHandlerExW = FakeCall(register)
        SetServiceStatus = FakeCall(report)
        StartServiceCtrlDispatcherW = FakeCall(dispatcher)
    monkeypatch.setattr(c, 'WinDLL', lambda *_args, **_kwargs: FakeScm(), raising=False)
    monkeypatch.setattr(c, 'WINFUNCTYPE', c.CFUNCTYPE, raising=False)
    result = service_host.dispatch(lambda stop, ready: ready(), _home_ras_test_id=test_id)
    return result, names, states


def test_production_scm_identity_remains_unchanged(monkeypatch):
    result, names, states = fake_dispatch(monkeypatch, None)
    assert result == 0
    assert names == [('table', 'CslVpnClient'), ('register', 'CslVpnClient')]
    assert states == [2, 4, 1]


def test_home_scm_and_pipe_are_bound_to_one_identity(monkeypatch):
    result, names, states = fake_dispatch(monkeypatch, TEST_ID)
    name = make_plan(TEST_ID).service_name
    assert result == 0
    assert names == [('table', name), ('register', name)]
    assert service_pipe._pipe_identity(TEST_ID)[1] == name
    assert states == [2, 4, 1]


def test_invalid_test_id_fails_before_any_scm_access(monkeypatch):
    monkeypatch.setattr(c, 'WinDLL', lambda *_a, **_k: pytest.fail('must not access SCM'), raising=False)
    for bad in ('', '0' * 31, '../bad', 'A' * 32):
        with pytest.raises(ValueError):
            service_host.dispatch(_home_ras_test_id=bad)
