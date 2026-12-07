import socket
import threading
import pytest
from cslvpn_client.service_openvpn_channel import OpenVpnManagementChannel
from cslvpn_client.service_openvpn_management import OpenVpnManagement
from cslvpn_client.service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError

SECRET = 'm' * 40


class FakeSocket:
    def __init__(self, *chunks): self.chunks = list(chunks); self.sent = []; self.closed = False; self.reads = 0
    def settimeout(self, value): self.timeout = value
    def recv(self, size):
        self.reads += 1
        if not self.chunks: raise socket.timeout()
        return self.chunks.pop(0)
    def sendall(self, data): self.sent.append(data)
    def close(self): self.closed = True


def make(*chunks, verify=None):
    sock = FakeSocket(*chunks)
    machine = OpenVpnManagement(SECRET, 'fake-user@hub', 'fake-password')
    channel = OpenVpnManagementChannel(sock, machine, verify or (lambda _: None))
    return channel, sock, machine


def test_peer_verified_before_reads_and_each_credential_send():
    checks = []
    channel, sock, _ = make(b'ENTER PASSWORD:', b'SUCCESS: password is correct\n',
        b">PASSWORD:Need 'Auth' username/password\n", verify=lambda sock: checks.append(sock.reads))
    cancel = threading.Event()
    for _ in range(3): assert channel.pump(cancel)
    assert sock.sent == [(SECRET + '\n').encode(), b'state on\n',
                         b'username "Auth" "fake-user@hub"\n', b'password "Auth" "fake-password"\n']
    assert len(checks) == 7 and checks[0] == 0
    assert channel.auth_prompt_count == 1
    channel.close(); channel.close()
    assert sock.closed and channel.state == 'closed'


def test_peer_rejection_cannot_read_or_send_secrets():
    def reject(_): raise PermissionError('fake-password')
    channel, sock, machine = make(b'ENTER PASSWORD:', verify=reject)
    with pytest.raises(PermanentTunnelError) as e: channel.pump(threading.Event())
    assert 'fake-password' not in str(e.value) and sock.reads == 0 and not sock.sent
    assert sock.closed and machine._password is None


def test_peer_disappears_after_read_before_first_secret():
    calls = []
    def verify(_):
        calls.append(1)
        if len(calls) > 1: raise PermissionError('wrong peer')
    channel, sock, _ = make(b'ENTER PASSWORD:', verify=verify)
    with pytest.raises(PermanentTunnelError): channel.pump(threading.Event())
    assert not sock.sent and sock.closed


def test_non_none_verifier_result_is_rejected():
    channel, sock, _ = make(b'ENTER PASSWORD:', verify=lambda _: True)
    with pytest.raises(PermanentTunnelError): channel.pump(threading.Event())
    assert not sock.sent and sock.closed


def test_idle_timeout_is_not_a_disconnect_but_eof_is():
    channel, sock, _ = make()
    assert not channel.pump(threading.Event(), .005)
    assert not sock.closed
    sock.chunks = [b'']
    with pytest.raises(TemporaryTunnelError): channel.pump(threading.Event())
    assert sock.closed and channel.state == 'closed'


def test_cancel_clears_secrets_without_sending():
    channel, sock, machine = make(b'ENTER PASSWORD:')
    cancel = threading.Event(); cancel.set()
    with pytest.raises(TemporaryTunnelError): channel.pump(cancel)
    assert not sock.sent and sock.closed and machine._password is None


def test_send_error_or_malformed_input_fail_closed_without_leaking():
    channel, sock, _ = make(b'ENTER PASSWORD:')
    def bad_send(_): raise OSError('fake-password')
    sock.sendall = bad_send
    with pytest.raises(TemporaryTunnelError) as exc: channel.pump(threading.Event())
    assert 'fake-password' not in str(exc.value) and sock.closed
    channel, sock, _ = make(b'\xff\n')
    with pytest.raises(PermanentTunnelError): channel.pump(threading.Event())
    assert sock.closed


def test_auth_rejection_closes_session_and_does_not_retry():
    channel, sock, machine = make(b'ENTER PASSWORD:', b'SUCCESS: password is correct\n',
                                  b">PASSWORD:Verification Failed: 'Auth'\n")
    cancel = threading.Event()
    channel.pump(cancel); channel.pump(cancel)
    with pytest.raises(AuthorizationRejected): channel.pump(cancel)
    assert sock.closed and machine._password is None
    with pytest.raises(PermanentTunnelError): channel.pump(cancel)


def test_cancellation_during_peer_verification_stops_first_secret():
    cancel = threading.Event(); checks = []
    def verify(_):
        checks.append(1)
        if len(checks) == 2: cancel.set()
    channel, sock, _ = make(b'ENTER PASSWORD:', verify=verify)
    with pytest.raises(TemporaryTunnelError): channel.pump(cancel)
    assert not sock.sent and sock.closed
