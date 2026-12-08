import pytest
from cslvpn_client.service_openvpn_management import OpenVpnManagement
from cslvpn_client.service_tunnels import AuthorizationRejected, PermanentTunnelError

SECRET = 'a' * 32


def ready(username='test@hub', password='secret'):
    machine = OpenVpnManagement(SECRET, username, password)
    assert machine.feed('>INFO:OpenVPN Management Interface Version') == []
    assert machine.feed('ENTER PASSWORD:') == [SECRET + '\n']
    assert machine.feed('SUCCESS: password is correct') == ['state on\n']
    return machine


def test_login_waits_for_correct_prompt_and_ack_before_any_other_command():
    machine = OpenVpnManagement(SECRET, 'user', 'secret')
    with pytest.raises(PermanentTunnelError): machine.feed('>HOLD:Waiting for hold release')
    machine = OpenVpnManagement(SECRET, 'user', 'secret')
    assert machine.feed('ENTER PASSWORD:') == [SECRET + '\n']
    with pytest.raises(PermanentTunnelError): machine.feed('ERROR: bad password')


def test_hold_and_credentials_replied_only_when_requested_and_escaped():
    machine = ready('user"@hub', 'a\\b"c')
    assert machine.feed('>HOLD:Waiting for hold release:0') == ['hold off\n', 'hold release\n']
    assert machine.feed(">PASSWORD:Need 'Auth' username/password") == [
        'username "Auth" "user\\"@hub"\n', 'password "Auth" "a\\\\b\\"c"\n']
    with pytest.raises(PermanentTunnelError): machine.feed(">PASSWORD:Need 'Private Key' password")


def test_connected_is_reported_only_on_valid_connected_state():
    machine = ready()
    machine.feed('>STATE:123,WAIT,,,,,,')
    assert machine.state == 'wait'
    machine.feed('>STATE:124,CONNECTED,SUCCESS,10.0.0.1,,,,')
    assert machine.state == 'connected'
    machine.feed('>STATE:125,RECONNECTING,tls-error,,,,')
    assert machine.state == 'reconnecting'
    with pytest.raises(PermanentTunnelError): machine.feed('>STATE:126,CONNECTED,FAIL,,,,')


def test_auth_rejection_never_includes_returned_message_or_credentials():
    machine = ready(password='secret-password')
    with pytest.raises(AuthorizationRejected) as exc:
        machine.feed(">PASSWORD:Verification Failed: 'Auth' ['sensitive error']")
    assert 'secret' not in str(exc.value) and 'sensitive' not in str(exc.value)
    assert machine.state == 'auth-failed'
    with pytest.raises(PermanentTunnelError):
        machine.feed(">PASSWORD:Need 'Auth' username/password")


@pytest.mark.parametrize('bad', ['bad\nline', 'bad\rline', 'bad\x00line', 'x' * 4097, '>STATE:a,CONNECTED,SUCCESS'])
def test_reject_malformed_or_oversized_input(bad):
    with pytest.raises(PermanentTunnelError): ready().feed(bad)


def test_reject_invalid_credentials_and_weak_management_password():
    for username, password in [('user\ninjected', 'pass'), ('user', 'pass\rbreak')]:
        with pytest.raises(ValueError): OpenVpnManagement(SECRET, username, password)
    with pytest.raises(ValueError): OpenVpnManagement('short', 'user', 'pass')


def test_auth_failure_state_blocks_cached_credential_resend():
    machine = ready()
    with pytest.raises(AuthorizationRejected):
        machine.feed('>STATE:123,RECONNECTING,auth-failure,,,,')
    with pytest.raises(PermanentTunnelError):
        machine.feed(">PASSWORD:Need 'Auth' username/password")


@pytest.mark.parametrize('bad', ['ERROR: failed', 'bad\nline', '>STATE:bad,CONNECTED,SUCCESS', '>FATAL:error'])
def test_any_protocol_error_poisoned_and_forgets_cached_credentials(bad):
    machine = ready('sensitive-user', 'sensitive-password')
    machine.feed('>STATE:123,CONNECTED,SUCCESS,,,')
    with pytest.raises(PermanentTunnelError) as exc:
        machine.feed(bad)
    assert 'sensitive' not in str(exc.value)
    assert machine.state in ('failed', 'fatal')
    assert machine._username is None and machine._password is None and machine._management_password is None
    with pytest.raises(PermanentTunnelError):
        machine.feed(">PASSWORD:Need 'Auth' username/password")


def test_auth_rejection_forgets_cached_credentials():
    machine = ready('user', 'sensitive-password')
    with pytest.raises(AuthorizationRejected):
        machine.feed(">PASSWORD:Verification Failed: 'Auth'")
    assert machine.state == 'auth-failed' and machine._username is None and machine._password is None
