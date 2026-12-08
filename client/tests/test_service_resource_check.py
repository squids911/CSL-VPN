import socket

import pytest

from cslvpn_client.resource_check import check_tcp_resource, parse_target


class Socket:
    def __init__(self, error=None): self.error = error; self.closed = False
    def __enter__(self): return self
    def __exit__(self, *args): self.closed = True
    def settimeout(self, seconds): self.timeout = seconds
    def connect(self, target):
        self.target = target
        if self.error: raise self.error


def test_private_literal_and_port_only():
    for address in ('10.93.0.1', '172.16.0.1', '172.31.255.254', '192.168.1.1'):
        assert parse_target(address, '445') == (address, 445)
    for address in ('127.0.0.1', '8.8.8.8', '169.254.1.1', '172.32.0.1',
                    'server.internal', '10.0.0.1/24', '::1', '', '10.0.0.1\n'):
        with pytest.raises(ValueError): parse_target(address, '445')
    for port in ('0', '65536', '-1', '1.0', ' 80', '٤٤٥', '', 445):
        with pytest.raises(ValueError): parse_target('10.93.0.1', port)


def test_one_bounded_connection_closes_and_does_not_echo_exceptions():
    for exc, expected in ((None, 'open'), (TimeoutError('secret'), 'timeout'),
                          (ConnectionRefusedError('secret'), 'unreachable')):
        sock = Socket(exc)
        def factory(family, kind):
            assert family == socket.AF_INET and kind == socket.SOCK_STREAM
            return sock
        assert check_tcp_resource('10.93.0.1', '445', _socket_factory=factory) == expected
        assert sock.target == ('10.93.0.1', 445) and sock.timeout == 3 and sock.closed


def test_invalid_input_never_opens_socket():
    def no_socket(*args): pytest.fail('socket was opened')
    with pytest.raises(ValueError):
        check_tcp_resource('example.test', '443', _socket_factory=no_socket)
