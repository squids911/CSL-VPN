import ctypes as c
import threading

import pytest

from cslvpn_client import service_ras_dial as ras
from cslvpn_client.service_tunnels import AuthorizationRejected, TemporaryTunnelError


class FakeRas:
    def __init__(self, *, handle=123, dial_error=0, state=ras._CONNECTED, error=0):
        self.handle, self.dial_error, self.state, self.error = handle, dial_error, state, error
        self.hangs = 0
        self.invalid = False
        self.status_error = 0
        self.hang_error = 0
        self.list_error = 0
        self.listed = False
        self.seen = None
        self.params = None

    def RasDialW(self, _extension, book, ptr, kind, notifier, out):
        self.params = c.cast(ptr, c.POINTER(ras._DialParams))
        p = self.params.contents
        self.seen = (book, p.entry, p.username, p.password, kind, bool(notifier))
        c.cast(out, c.POINTER(ras.w.HANDLE)).contents.value = self.handle
        return self.dial_error

    def RasGetConnectStatusW(self, _handle, ptr):
        if self.invalid: return ras._INVALID_HANDLE
        if self.status_error: return self.status_error
        value = c.cast(ptr, c.POINTER(ras._Status)).contents
        value.state, value.error = self.state, self.error
        return 0

    def RasEnumConnectionsW(self, ptr, _size, count):
        from cslvpn_client.windows_network import RasConn, U32
        if self.list_error: return self.list_error
        c.cast(count, c.POINTER(U32)).contents.value = int(self.listed)
        if self.listed: c.cast(ptr, c.POINTER(RasConn)).contents.handle = self.handle
        return 0

    def RasHangUpW(self, _handle):
        self.hangs += 1
        if self.hang_error: return self.hang_error
        self.invalid = True
        return 0


NAME = 'cslv-' + 'a' * 20


def start(api):
    return ras.RasDialSession(api).start('common.pbk', NAME, 'alice@hub', 'secret')


def test_dial_uses_explicit_credentials_and_clears_buffer(monkeypatch):
    api = FakeRas()
    original_memset = ras.c.memset
    wiped = []
    def track(ptr, value, size):
        result = original_memset(ptr, value, size)
        wiped.append(c.string_at(ptr, size))
        return result
    monkeypatch.setattr(ras.c, 'memset', track)
    session = start(api)
    assert api.seen == ('common.pbk', NAME, 'alice@hub', 'secret', 2, True)
    # Inspect only while the buffer is still live, inside the memset call.
    assert wiped and wiped[-1] == bytes(c.sizeof(ras._DialParams))
    session.wait_connected(threading.Event(), 1)
    assert session.alive()
    session.close()
    assert api.hangs == 1
    assert not session.alive()
    session.close()
    assert api.hangs == 1


def test_nonzero_dial_with_handle_is_still_hung_up():
    api = FakeRas(dial_error=691)
    session = start(api)
    with pytest.raises(AuthorizationRejected): session.wait_connected(threading.Event(), 1)
    session.close()
    assert api.hangs == 1


def test_cancel_never_loses_live_handle():
    api = FakeRas(state=0)
    session = start(api)
    cancel = threading.Event(); cancel.set()
    with pytest.raises(TemporaryTunnelError): session.wait_connected(cancel, 1)
    session.close()
    assert api.hangs == 1


def test_unknown_cleanup_state_does_not_discard_handle():
    api = FakeRas()
    session = start(api)
    api.hang_error = 5
    with pytest.raises(OSError): session.close()
    api.hang_error = 0
    session.close()
    assert api.hangs == 2


def test_unknown_status_after_hangup_does_not_repeat_hangup():
    api = FakeRas()
    session = start(api)
    assert session._status() is not None
    def hang(_): api.hangs += 1; return 0
    api.RasHangUpW = hang
    api.status_error = 5
    with pytest.raises(OSError): session.close()
    api.status_error = 0; api.invalid = True
    session.close()
    assert api.hangs == 1


def test_auth_error_and_invalid_credential_do_not_leak_secrets():
    api = FakeRas(state=ras._DISCONNECTED, error=691)
    session = start(api)
    with pytest.raises(AuthorizationRejected) as e: session.wait_connected(threading.Event(), 1)
    assert 'secret' not in str(e.value)
    session.close()
    with pytest.raises(ValueError): ras._credential('😀' * 129)
    with pytest.raises(ValueError): ras._credential('secret\x00other')


def test_668_requires_invalid_status_and_successful_absence_check():
    api = FakeRas(); session = start(api)
    api.hang_error = 668
    # 668 alone cannot authorize deletion, nor can an enumeration error.
    with pytest.raises(TemporaryTunnelError): session.close(timeout=.001)
    api.invalid = True; api.list_error = 5
    with pytest.raises(OSError): session.close()
    api.list_error = 0; api.listed = True
    with pytest.raises(TemporaryTunnelError): session.close(timeout=.001)
    api.listed = False
    session.close()
    assert api.hangs >= 4


def test_literal_ras_saved_password_placeholder_is_not_used_as_a_secret():
    api = FakeRas()
    with pytest.raises(ValueError):
        ras.RasDialSession(api).start('common.pbk', NAME, 'user', '*' * 16)
    assert api.seen is None


def test_initial_invalid_status_can_become_valid_without_redial():
    api = FakeRas()
    original = api.RasGetConnectStatusW
    calls = []
    def initially_unavailable(handle, ptr):
        calls.append(1)
        return ras._INVALID_HANDLE if len(calls) == 1 else original(handle, ptr)
    api.RasGetConnectStatusW = initially_unavailable
    session = start(api)
    session.wait_connected(threading.Event(), timeout=1)
    assert len(calls) >= 2 and session.alive()
    session.close()


def test_cancel_with_never_valid_status_keeps_ownership_even_if_not_listed():
    api = FakeRas()
    session = start(api)
    api.invalid = True
    api.hang_error = 668
    with pytest.raises(TemporaryTunnelError): session.close(timeout=.001)
    assert not session.closed()
    # A later status may become valid; the failed query was not closure proof.
    api.invalid = False
    assert session._status() is not None
    api.invalid = True
    session.close()
    assert session.closed()


def test_successful_hangup_without_any_valid_status_keeps_handle():
    api = FakeRas()
    session = start(api)
    api.invalid = True
    with pytest.raises(TemporaryTunnelError): session.close(timeout=.001)
    assert not session.closed()
    api.invalid = False
    assert session._status() is not None
    api.invalid = True
    session.close()
    assert session.closed()


def test_pending_hangup_retries_until_handle_becomes_visible():
    api = FakeRas()
    original_status = api.RasGetConnectStatusW
    calls = []
    def status(handle, ptr):
        calls.append(1)
        if len(calls) <= 2: return ras._INVALID_HANDLE
        return original_status(handle, ptr)
    api.RasGetConnectStatusW = status
    original_hang = api.RasHangUpW
    hangs = []
    def hang(handle):
        hangs.append(1)
        if len(hangs) == 1: return 668
        return original_hang(handle)
    api.RasHangUpW = hang
    session = start(api)
    session.close(timeout=1)
    assert len(hangs) == 2 and session.closed()


def test_terminal_633_alone_does_not_prove_unobservable_attempt_was_cleaned_up():
    # Observed on Windows CI: OpenPort callback, error 633, then status=6
    # and hangup=668. A failure notification ends the dial, but does not
    # document successful release of the non-NULL RAS handle or its effects.
    api = FakeRas(state=0)
    session = start(api)
    session._callback(0, 0, api.handle, 0, 0, 633, 0)
    assert session._terminal == (0, 633)
    with pytest.raises(TemporaryTunnelError):
        session.wait_connected(threading.Event(), 1)
    api.invalid = True
    api.hang_error = 668
    with pytest.raises(TemporaryTunnelError):
        session.close(timeout=.001)
    assert not session.closed() and api.hangs >= 1


def test_close_gives_starting_handle_bounded_grace_before_hangup():
    api = FakeRas(state=0)
    original = api.RasGetConnectStatusW
    status_calls = []
    def starting(handle, ptr):
        status_calls.append(1)
        if len(status_calls) <= 2: return ras._INVALID_HANDLE
        return original(handle, ptr)
    api.RasGetConnectStatusW = starting
    original_hangup = api.RasHangUpW
    def hangup(handle):
        assert len(status_calls) >= 3, 'hung up before initial status became observable'
        return original_hangup(handle)
    api.RasHangUpW = hangup
    session = start(api)
    session.close(timeout=1)
    assert session.closed() and api.hangs == 1


def test_close_still_attempts_hangup_if_grace_never_produces_status():
    api = FakeRas(state=0); api.invalid = True; api.hang_error = 668
    session = start(api)
    with pytest.raises(TemporaryTunnelError): session.close(timeout=.02)
    assert api.hangs >= 1 and not session.closed()


def test_status_error_during_grace_does_not_prevent_hangup():
    api = FakeRas(state=0); api.status_error = 5
    session = start(api)
    with pytest.raises(TemporaryTunnelError): session.close(timeout=.02)
    assert api.hangs == 1 and not session.closed()


@pytest.mark.parametrize('output_handle', [None, 123])
def test_exception_during_native_dial_never_proves_null_or_nonnull_handle_closed(output_handle, monkeypatch):
    api = FakeRas()
    def interrupted(_extension, _book, _ptr, _kind, _notifier, output):
        if output_handle is not None:
            c.cast(output, c.POINTER(ras.w.HANDLE)).contents.value = output_handle
        raise OSError('synthetic unknown native call outcome')
    api.RasDialW = interrupted
    session = ras.RasDialSession(api)
    original = ras.c.memset
    wipes = []
    def track(ptr, value, size):
        result = original(ptr, value, size)
        wipes.append(c.string_at(ptr, size))
        return result
    monkeypatch.setattr(ras.c, 'memset', track)
    with pytest.raises(OSError):
        session.start('common.pbk', NAME, 'alice@hub', 'secret')
    assert wipes[-1] == bytes(c.sizeof(ras._DialParams))
    assert not session.closed()
    with pytest.raises(TemporaryTunnelError, match='uncertain'):
        session.close()
    with pytest.raises(TemporaryTunnelError, match='uncertain'):
        session.wait_connected(threading.Event(), 1)
    with pytest.raises(TemporaryTunnelError, match='uncertain'):
        session.alive()
    assert api.hangs == 0 and not session.closed()


def test_normal_native_return_with_null_handle_can_be_closed():
    api = FakeRas(handle=None, dial_error=691)
    session = start(api)
    with pytest.raises(AuthorizationRejected):
        session.wait_connected(threading.Event(), 1)
    session.close()
    assert session.closed() and api.hangs == 0
