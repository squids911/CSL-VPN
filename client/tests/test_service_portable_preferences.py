import pytest

from cslvpn_client.portable_preferences import decode_preferences, encode_preferences


def test_round_trip_only_two_boolean_flags():
    expected = {'auto_connect': True, 'auto_reconnect': False}
    data = encode_preferences(expected)
    assert decode_preferences(data) == expected
    assert b'private' not in data and b'password' not in data


@pytest.mark.parametrize('data', [
    b'', b'x' * 1025, b'\xff', b'{}',
    b'{"format":"cslvpn-preferences","version":1,"version":1,"settings":{}}',
    b'{"format":"cslvpn-preferences","version":true,"settings":{"auto_connect":true,"auto_reconnect":false}}',
    b'{"format":"cslvpn-preferences","version":1,"settings":{"auto_connect":true,"auto_reconnect":false,"secret":"private-key"}}',
    b'{"format":"cslvpn-preferences","version":1,"settings":{"auto_connect":1,"auto_reconnect":false}}',
])
def test_reject_invalid_unknown_duplicate_and_never_echo(data):
    with pytest.raises(ValueError) as error:
        decode_preferences(data)
    assert str(error.value) == 'invalid preferences file'


def test_bad_values_cannot_be_exported():
    for value in ({'auto_connect': True}, {'auto_connect': 1, 'auto_reconnect': True},
                  {'auto_connect': True, 'auto_reconnect': True, 'server': 'secret'}):
        with pytest.raises(ValueError): encode_preferences(value)
