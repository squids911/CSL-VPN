"""Identity separation with fake Windows APIs; not a real service or VPN test."""
import ctypes as c
import threading
from types import SimpleNamespace

import pytest

from cslvpn_client import service_pipe as pipe
from cslvpn_client.service_home_ras_plan import make_plan

TEST_ID = '0123456789abcdef0123456789abcdef'


def test_namespace_is_derived_as_a_pair_and_production_is_unchanged():
    assert pipe._pipe_identity() == (pipe.PIPE_NAME, 'CslVpnClient')
    plan = make_plan(TEST_ID)
    assert pipe._pipe_identity(TEST_ID) == (plan.pipe_name, plan.service_name)
    for bad in ('', 'X' * 32, '0' * 31, r'\\.\pipe\CSL-VPN-Service-v1', '../bad'):
        with pytest.raises(ValueError): pipe._pipe_identity(bad)


def test_server_creates_only_test_pipe_and_keeps_security_flags(monkeypatch):
    calls = []
    stop = threading.Event()
    def create(*args):
        calls.append(args)
        return 123
    kernel = SimpleNamespace(CreateNamedPipeW=create, LocalFree=lambda *_: None,
                             CloseHandle=lambda *_: None)
    advapi = SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=lambda *_: True)
    monkeypatch.setattr(pipe, '_win', lambda: (kernel, advapi))
    pipe.run_pipe(stop, ready=stop.set, _home_ras_test_id=TEST_ID)
    assert len(calls) == 1
    assert calls[0][0] == make_plan(TEST_ID).pipe_name
    assert calls[0][1] & 0x80000  # FIRST_PIPE_INSTANCE
    assert calls[0][2] & 0x8  # REJECT_REMOTE_CLIENTS


def test_client_verifies_paired_test_service_and_pipe_owner(monkeypatch):
    calls = []
    def pid(_handle, out):
        c.cast(out, c.POINTER(pipe.w.DWORD)).contents.value = 99
        return True
    def status(_service, _kind, out, _size, _needed):
        info = c.cast(out, c.POINTER(pipe.ServiceStatusProcess)).contents
        info.state, info.pid = 4, 99
        return True
    kernel = SimpleNamespace(GetNamedPipeServerProcessId=pid)
    advapi = SimpleNamespace(OpenSCManagerW=lambda *_: 1,
        OpenServiceW=lambda _manager, name, _access: calls.append(name) or 2,
        QueryServiceStatusEx=status, CloseServiceHandle=lambda *_: None)
    monkeypatch.setattr(pipe, '_verify_pipe_owner', lambda *_: calls.append('owner-check'))
    pipe._verify_server(123, kernel, advapi, _home_ras_test_id=TEST_ID)
    assert calls == [make_plan(TEST_ID).service_name, 'owner-check']
    calls.clear()
    pipe._verify_server(123, kernel, advapi)
    assert calls == ['CslVpnClient', 'owner-check']

    def different_pid(_service, _kind, out, _size, _needed):
        info = c.cast(out, c.POINTER(pipe.ServiceStatusProcess)).contents
        info.state, info.pid = 4, 100
        return True
    advapi.QueryServiceStatusEx = different_pid
    calls.clear()
    with pytest.raises(PermissionError):
        pipe._verify_server(123, kernel, advapi, _home_ras_test_id=TEST_ID)
    assert calls == [make_plan(TEST_ID).service_name]  # no request or owner check


def test_test_pipe_does_not_expose_mutating_queries_before_windows_calls(monkeypatch):
    monkeypatch.setattr(pipe, '_win', lambda: pytest.fail('must reject before OS'))
    for method in ('set_server', 'set_tunnel_desired', 'app_snapshot'):
        with pytest.raises(ValueError):
            pipe._query(method, _home_ras_test_id=TEST_ID)
    with pytest.raises(ValueError):
        pipe._query('status', changes={}, _home_ras_test_id=TEST_ID)
    with pytest.raises(ValueError):
        pipe._query('status', _home_ras_test_id='../bad')
