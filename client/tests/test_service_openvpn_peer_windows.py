import pytest
from cslvpn_client.service_openvpn_peer_windows import peer_matches

LOCAL = ('127.0.0.1', 52000)
REMOTE = ('127.0.0.1', 24000)
ROW = (5, '127.0.0.1', 24000, '127.0.0.1', 52000, 123)


def test_exact_established_remote_tuple_and_process_required():
    assert peer_matches([ROW], LOCAL, REMOTE, 123)
    assert not peer_matches([ROW], LOCAL, REMOTE, 124)
    assert not peer_matches([(2, *ROW[1:])], LOCAL, REMOTE, 123)
    assert not peer_matches([ROW, ROW], LOCAL, REMOTE, 123)
    assert not peer_matches([(5, LOCAL[0], LOCAL[1], REMOTE[0], REMOTE[1], 123)], LOCAL, REMOTE, 123)


@pytest.mark.parametrize('local,remote,pid', [
    (('0.0.0.0', 52000), REMOTE, 123), (LOCAL, ('192.0.2.1', 24000), 123),
    (LOCAL, REMOTE, True), (LOCAL, ('127.0.0.1', 0), 123), (LOCAL, REMOTE, 0),
])
def test_invalid_loopback_identity_fails(local, remote, pid):
    with pytest.raises(ValueError): peer_matches([], local, remote, pid)


def test_live_handle_required_before_and_after_tcp_snapshot():
    import socket
    from cslvpn_client.service_openvpn_peer_windows import verify_loopback_peer
    class Channel:
        family = socket.AF_INET
        type = socket.SOCK_STREAM
        def getsockname(self): return LOCAL
        def getpeername(self): return REMOTE
    class Process:
        pid = 123
        def __init__(self, checks): self.checks = iter(checks)
        def running(self): return next(self.checks)
    verify_loopback_peer(Channel(), Process([True, True]), table=lambda: [ROW])
    with pytest.raises(RuntimeError): verify_loopback_peer(Channel(), Process([True, False]), table=lambda: [ROW])
    with pytest.raises(PermissionError): verify_loopback_peer(Channel(), Process([True]), table=lambda: [(*ROW[:5], 999)])
