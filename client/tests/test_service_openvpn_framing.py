import pytest
from cslvpn_client.service_openvpn_framing import OpenVpnManagementFramer
from cslvpn_client.service_tunnels import PermanentTunnelError


def test_prompt_and_lines_framed_at_every_byte_boundary():
    data = b'ENTER PASSWORD:SUCCESS: password is correct\r\n>INFO:caf\xc3\xa9\n'
    expected = ['ENTER PASSWORD:', 'SUCCESS: password is correct', '>INFO:caf\u00e9']
    for index in range(len(data) + 1):
        framer = OpenVpnManagementFramer()
        assert framer.feed(data[:index]) + framer.feed(data[index:]) == expected
        framer.finish()
    framer = OpenVpnManagementFramer()
    out = []
    for value in data:
        out.extend(framer.feed(bytes([value])))
    assert out == expected
    framer.finish()


def test_info_may_precede_prompt_and_bounded_lines_interleave():
    f = OpenVpnManagementFramer()
    assert f.feed(b'>INFO:hello\r\nENTER PASS') == ['>INFO:hello']
    assert f.feed(b'WORD:') == ['ENTER PASSWORD:']
    assert f.feed(b'>HOLD:wait\n>STATE:123,WAIT,\n') == ['>HOLD:wait', '>STATE:123,WAIT,']
    f.finish()


@pytest.mark.parametrize('data', [b'a\x00b\n', b'a\rb\n', b'\xff\n', b'a' * 4097 + b'\n', b'a' * 16385])
def test_bad_frames_poison_framer_without_reflecting_input(data):
    f = OpenVpnManagementFramer()
    with pytest.raises(PermanentTunnelError) as exc:
        f.feed(data)
    assert 'aaaa' not in str(exc.value)
    with pytest.raises(PermanentTunnelError): f.feed(b'SUCCESS:\n')


def test_pending_fragment_is_bounded_and_eof_is_not_silently_accepted():
    f = OpenVpnManagementFramer()
    assert f.feed(b'a' * 12000) == []
    with pytest.raises(PermanentTunnelError): f.feed(b'a' * 5000)
    f = OpenVpnManagementFramer()
    assert f.feed(b'ENTER PASS') == []
    with pytest.raises(PermanentTunnelError): f.finish()


def test_repeated_prompt_is_not_emitted_without_line_termination():
    f = OpenVpnManagementFramer()
    assert f.feed(b'ENTER PASSWORD:ENTER PASSWORD:') == ['ENTER PASSWORD:']
    with pytest.raises(PermanentTunnelError): f.finish()
