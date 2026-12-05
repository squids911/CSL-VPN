"""Portable validation tests; real kernel behavior is tested separately in CI."""
import pytest
from cslvpn_client.service_windows_job import _inputs


def test_valid_windows_arguments_are_quoted_not_interpreted_by_a_shell():
    result = _inputs(r'C:\Program Files\OpenVPN\bin\openvpn.exe', ['--config', r'C:\private dir\one.ovpn'], r'C:\private dir')
    assert result == r'"C:\Program Files\OpenVPN\bin\openvpn.exe" --config "C:\private dir\one.ovpn"'


@pytest.mark.parametrize('exe,args,cwd', [
    ('openvpn.exe', [], r'C:\safe'),
    (r'C:\safe\openvpn.exe', [], 'relative'),
    ('C:\\safe\\openvpn.exe\0bad', [], r'C:\safe'),
    (r'C:\safe\openvpn.exe', ['one\0two'], r'C:\safe'),
    (r'C:\safe\openvpn.exe', ['x'] * 65, r'C:\safe'),
    (r'C:\safe\openvpn.exe', ['x' * 32760], r'C:\safe'),
    (r'C:\safe\openvpn.exe', ('tuple',), r'C:\safe'),
])
def test_invalid_process_invocations_rejected(exe, args, cwd):
    with pytest.raises(ValueError): _inputs(exe, args, cwd)
