"""HOME credential channel with fake pipes/SCM; no real Windows connection."""
import ctypes as c
import json
import threading
from types import SimpleNamespace

import pytest

from cslvpn_client import service_pipe as pipe
from cslvpn_client.service_home_ras_control import HomeRasController
from test_home_ras_protocol import request

TEST_ID = '0123456789abcdef0123456789abcdef'
STATUS = b'{"version":1,"method":"status"}'


def test_home_handler_cannot_attach_to_production_or_relaxed_pipe(monkeypatch):
    monkeypatch.setattr(pipe, '_win', lambda: pytest.fail('must reject before Windows API'))
    controller = HomeRasController(TEST_ID)
    stop = threading.Event()
    cases = [
        {'_home_ras_handler': controller},
        {'_home_ras_test_id': TEST_ID, '_home_ras_handler': controller, 'local_readers': True},
        {'_home_ras_test_id': TEST_ID, '_home_ras_handler': controller, '_test_default_owner': True},
        {'_home_ras_test_id': TEST_ID, '_home_ras_handler': controller, 'snapshot_provider': lambda: {}},
        {'_home_ras_test_id': '1' * 32, '_home_ras_handler': controller},
        {'_home_ras_test_id': TEST_ID, '_home_ras_handler': object()},
    ]
    for kwargs in cases:
        with pytest.raises(ValueError): pipe.run_pipe(stop, **kwargs)


def test_home_control_pipe_uses_high_integrity_system_admin_acl(monkeypatch):
    seen = []
    stop = threading.Event()
    def convert(sddl, *_args): seen.append(sddl); return True
    kernel = SimpleNamespace(CreateNamedPipeW=lambda *_args: 123, LocalFree=lambda *_: None,
                             CloseHandle=lambda *_: None)
    advapi = SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=convert)
    monkeypatch.setattr(pipe, '_win', lambda: (kernel, advapi))
    controller = HomeRasController(TEST_ID)
    pipe.run_pipe(stop, ready=stop.set, _home_ras_test_id=TEST_ID, _home_ras_handler=controller)
    assert seen == [pipe.PIPE_SDDL_HOME_CONTROL]
    assert ';;;AU' not in seen[0] and 'S:(ML;;NW;;;HI)' in seen[0]


def test_authenticated_client_verifies_identity_before_secret_and_wipes_native_buffer(monkeypatch):
    calls, held = [], []
    reply = b'{"ok":true,"version":1,"accepted":true}'
    def open_pipe(name, *_args): calls.append(('open', name)); return 123
    def write(_handle, buffer, length, sent, _overlapped):
        assert calls[-1] == ('verify', TEST_ID)
        calls.append(('write', length))
        assert b'fake-password' in c.string_at(buffer, length)
        held.append(buffer)
        c.cast(sent, c.POINTER(pipe.w.DWORD)).contents.value = length
        return True
    def read(_handle, buffer, _capacity, got, _overlapped):
        c.memmove(buffer, reply, len(reply))
        c.cast(got, c.POINTER(pipe.w.DWORD)).contents.value = len(reply)
        return True
    kernel = SimpleNamespace(CreateFileW=open_pipe, SetNamedPipeHandleState=lambda *_: True,
        WriteFile=write, ReadFile=read, CloseHandle=lambda _h: calls.append(('close', _h)))
    monkeypatch.setattr(pipe, '_win', lambda: (kernel, object()))
    monkeypatch.setattr(pipe, '_verify_server', lambda _h, _k, _a, **kw: calls.append(('verify', kw['_home_ras_test_id'])))
    assert pipe.query_home_ras_control(TEST_ID, request()) == {'ok': True, 'version': 1, 'accepted': True}
    assert calls[0][1] == pipe._pipe_identity(TEST_ID)[0]
    assert calls[-1] == ('close', 123)
    assert bytes(held[0]) == b'\0' * len(held[0])


def test_native_buffer_is_wiped_even_if_write_fails(monkeypatch):
    held = []
    def write(_handle, buffer, _length, _sent, _overlapped):
        held.append(buffer)
        return False
    kernel = SimpleNamespace(CreateFileW=lambda *_: 123, SetNamedPipeHandleState=lambda *_: True,
        WriteFile=write, CloseHandle=lambda *_: None)
    monkeypatch.setattr(pipe, '_win', lambda: (kernel, object()))
    monkeypatch.setattr(pipe, '_verify_server', lambda *_a, **_k: None)
    monkeypatch.setattr(c, 'get_last_error', lambda: 5, raising=False)
    with pytest.raises(OSError): pipe.query_home_ras_control(TEST_ID, request())
    assert bytes(held[0]) == b'\0' * len(held[0])


def test_spoofed_or_unverified_service_gets_no_credentials(monkeypatch):
    calls = []
    kernel = SimpleNamespace(CreateFileW=lambda *_: 123, CloseHandle=lambda h: calls.append(('close', h)),
        WriteFile=lambda *_: pytest.fail('must not send secrets'))
    monkeypatch.setattr(pipe, '_win', lambda: (kernel, object()))
    def reject(*_args, **_kw): raise PermissionError('wrong service identity')
    monkeypatch.setattr(pipe, '_verify_server', reject)
    with pytest.raises(PermissionError): pipe.query_home_ras_control(TEST_ID, request())
    assert calls == [('close', 123)]


def test_malformed_or_production_frames_do_not_open_pipe(monkeypatch):
    monkeypatch.setattr(pipe, '_win', lambda: pytest.fail('must reject before OS call'))
    with pytest.raises(ValueError): pipe.query_home_ras_control(TEST_ID, b'{"secret":"fake-password"}')
    with pytest.raises(ValueError): pipe._query('status', _home_request=request())
    with pytest.raises(ValueError): pipe._query('set_server', _home_ras_test_id=TEST_ID, _home_request=request())


def test_client_never_returns_unexpected_or_secret_response_fields(monkeypatch):
    status = {'ok': True, 'version': 1, 'state': 'connected', 'outcome': 'connected', 'traffic': 'not-run'}
    monkeypatch.setattr(pipe, '_query', lambda *_a, **_k: status)
    assert pipe.query_home_ras_control(TEST_ID, STATUS) == status
    for value in ({**status, 'secret': 'fake-password'}, {**status, 'state': 'fake-password'},
                  {**status, 'version': True}, {**status, 'ok': False}):
        monkeypatch.setattr(pipe, '_query', lambda *_a, _v=value, **_k: _v)
        with pytest.raises(ValueError) as exc: pipe.query_home_ras_control(TEST_ID, STATUS)
        assert 'fake-password' not in str(exc.value)


def test_server_dispatches_to_home_handler_without_echo(monkeypatch):
    stop = threading.Event(); output = []
    def read(_handle, buffer, _capacity, got, _overlapped):
        c.memmove(buffer, STATUS, len(STATUS))
        c.cast(got, c.POINTER(pipe.w.DWORD)).contents.value = len(STATUS)
        return True
    def write(_handle, out, length, sent, _overlapped):
        output.append(c.string_at(out, length)); stop.set()
        c.cast(sent, c.POINTER(pipe.w.DWORD)).contents.value = length
        return True
    kernel = SimpleNamespace(ReadFile=read, WriteFile=write)
    controller = HomeRasController(TEST_ID)
    pipe._serve_one(kernel, 123, stop, home_ras_handler=controller)
    assert json.loads(output[0]) == {'ok': True, 'version': 1, 'state': 'new', 'outcome': 'not-run', 'traffic': 'not-run'}


def test_server_fails_closed_in_local_readers_mode(monkeypatch):
    stop = threading.Event(); output = []
    def read(_handle, buffer, _capacity, got, _overlapped):
        c.memmove(buffer, STATUS, len(STATUS)); c.cast(got, c.POINTER(pipe.w.DWORD)).contents.value = len(STATUS)
        return True
    def write(_handle, out, length, sent, _overlapped):
        output.append(c.string_at(out, length)); stop.set()
        return True
    monkeypatch.setattr(pipe, '_privileged_pipe_client', lambda *_: False)
    handler = SimpleNamespace(handle=lambda *_: pytest.fail('handler must not see request'))
    pipe._serve_one(SimpleNamespace(ReadFile=read, WriteFile=write), 123, stop,
                    authorize_advapi=object(), home_ras_handler=handler)
    assert json.loads(output[0]) == {'ok': False, 'error': 'operation_unavailable'}
