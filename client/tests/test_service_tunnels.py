"""The lifecycle policy uses only fake drivers: it never modifies a real VPN."""
import threading
import time

import pytest

from cslvpn_client.service_tunnels import (
    AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError, TunnelController,
)


def wait_for(test, timeout=3):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if test(): return
        time.sleep(.005)
    raise AssertionError('condition not reached')


class Driver:
    def __init__(self):
        self.lock = threading.Lock()
        self.started = []
        self.disconnected = []
        self.alive_value = True
    def connect(self, slug, cancel):
        with self.lock: self.started.append(slug)
        return object()
    def disconnect(self, slug, handle):
        with self.lock: self.disconnected.append((slug, handle))
    def alive(self, slug, handle):
        return self.alive_value


def test_autoconnect_respects_both_global_and_network_flags_and_manual_override():
    driver = Driver()
    ctl = TunnelController({'one': True, 'two': False}, driver, global_auto=True, health_interval=10)
    try:
        wait_for(lambda: ctl.status('one')['state'] == 'connected')
        assert ctl.status('two') == {'state': 'idle', 'desired': False}
        assert driver.started == ['one']
        ctl.set_desired('one', False)
        wait_for(lambda: ctl.status('one')['state'] == 'idle')
        assert not ctl.status('one')['desired']
        ctl.set_desired('two', True)
        wait_for(lambda: ctl.status('two')['state'] == 'connected')
    finally:
        assert ctl.close(2)
    assert [slug for slug, _ in driver.disconnected] == ['one', 'two']
    other = TunnelController({'one': True}, Driver(), global_auto=False)
    assert other.status('one') == {'state': 'idle', 'desired': False}
    assert other.close(2)


def test_late_connect_after_manual_disconnect_is_removed_before_reconnect():
    gate, entered = threading.Event(), threading.Event()
    class Slow(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            if len(self.started) == 1:
                entered.set(); gate.wait(2)
                assert cancel.is_set()
            return len(self.started)
    driver = Slow()
    ctl = TunnelController({'office': True}, driver, health_interval=10)
    try:
        assert entered.wait(1)
        ctl.set_desired('office', False)
        ctl.set_desired('office', True)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        assert driver.started == ['office', 'office']
        assert driver.disconnected == [('office', 1)]
    finally:
        gate.set()
        assert ctl.close(2)
    assert driver.disconnected == [('office', 1), ('office', 2)]


def test_authorization_denial_blocks_retries_until_explicit_request():
    class Deny(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            if len(self.started) == 1: raise AuthorizationRejected('secret')
            return object()
    driver = Deny()
    ctl = TunnelController({'office': True}, driver, delays=(.01,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'blocked')
        assert ctl.status('office')['desired'] is False
        assert ctl.inactive('office')
        time.sleep(.05)
        assert len(driver.started) == 1 and 'secret' not in str(ctl.status('office'))
        ctl.set_desired('office', True)
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
    finally:
        assert ctl.close(2)


def test_temporary_failure_retries_but_permanent_failure_does_not():
    class Broken(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            if slug == 'permanent': raise PermanentTunnelError('private-key')
            if self.started.count(slug) == 1: raise TemporaryTunnelError('unavailable')
            return object()
    driver = Broken()
    ctl = TunnelController({'transient': True, 'permanent': True}, driver,
                           delays=(.02,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('transient')['state'] == 'connected')
        wait_for(lambda: ctl.status('permanent')['state'] == 'error')
        time.sleep(.05)
        assert driver.started.count('transient') == 2
        assert driver.started.count('permanent') == 1
        assert ctl.status('permanent')['desired'] is False and ctl.inactive('permanent')
        assert 'private-key' not in str(ctl.status('permanent'))
    finally:
        assert ctl.close(2)


def test_unresponsive_driver_cannot_release_ownership_prematurely():
    gate, started = threading.Event(), threading.Event()
    class Slow(Driver):
        def connect(self, slug, cancel):
            started.set(); gate.wait(2)
            return object()
    driver = Slow()
    ctl = TunnelController({'office': True}, driver)
    assert started.wait(1)
    assert ctl.close(.01) is False
    with pytest.raises(RuntimeError): ctl.set_desired('office', True)
    gate.set()
    assert ctl.close(2) is True
    assert len(driver.disconnected) == 1


def test_cleanup_failure_keeps_handle_and_blocks_new_connection_until_removed():
    class FailingDown(Driver):
        attempts = 0
        def disconnect(self, slug, handle):
            self.attempts += 1
            if self.attempts == 1: raise OSError('unknown outcome')
            super().disconnect(slug, handle)
    driver = FailingDown()
    ctl = TunnelController({'office': True}, driver, delays=(.02,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        ctl.set_desired('office', False)
        wait_for(lambda: ctl.status('office')['state'] == 'idle')
        assert driver.attempts == 2 and len(driver.disconnected) == 1
    finally:
        assert ctl.close(2)


def test_cleanup_in_progress_is_not_inactive_even_after_manual_disconnect():
    entered, gate = threading.Event(), threading.Event()
    class SlowDown(Driver):
        def disconnect(self, slug, handle):
            entered.set()
            gate.wait(2)
            super().disconnect(slug, handle)
    ctl = TunnelController({'office': True}, SlowDown(), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        ctl.set_desired('office', False)
        assert entered.wait(1)
        assert ctl.status('office') == {'state': 'disconnecting', 'desired': False}
        assert not ctl.inactive('office')
        gate.set()
        wait_for(lambda: ctl.inactive('office'))
    finally:
        gate.set()
        assert ctl.close(2)


def test_dead_tunnel_is_cleaned_up_before_bounded_reconnect():
    driver = Driver()
    ctl = TunnelController({'office': True}, driver, delays=(.02,), health_interval=.02)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        driver.alive_value = False
        wait_for(lambda: len(driver.disconnected) >= 1)
        driver.alive_value = True
        wait_for(lambda: len(driver.started) >= 2 and ctl.status('office')['state'] == 'connected')
    finally:
        assert ctl.close(2)


def test_invalid_controller_inputs_are_rejected():
    for config in ({'../bad': True}, {'office': 1}, {'office': None}, {str(i): True for i in range(9)}):
        with pytest.raises(ValueError): TunnelController(config, Driver())
    with pytest.raises(ValueError): TunnelController({'office': True}, Driver(), delays=(0,))


def test_manual_disconnect_during_failed_connect_reaches_idle():
    gate, entered = threading.Event(), threading.Event()
    class SlowFail(Driver):
        def connect(self, slug, cancel):
            entered.set(); gate.wait(2)
            raise TemporaryTunnelError('timed out')
    ctl = TunnelController({'office': True}, SlowFail())
    try:
        assert entered.wait(1)
        ctl.set_desired('office', False)
        gate.set()
        wait_for(lambda: ctl.status('office') == {'state': 'idle', 'desired': False})
    finally:
        gate.set()
        assert ctl.close(2)


def test_dead_tunnel_does_not_reconnect_when_disabled():
    driver = Driver()
    ctl = TunnelController({'office': True}, driver, auto_reconnect=False, health_interval=.01)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        driver.alive_value = False
        wait_for(lambda: ctl.status('office')['state'] == 'error')
        assert ctl.status('office')['desired'] is False
        assert len(driver.started) == 1 and len(driver.disconnected) == 1
    finally:
        assert ctl.close(2)


def test_dynamic_networks_can_only_be_removed_when_inactive():
    driver = Driver()
    ctl = TunnelController({}, driver, health_interval=10)
    try:
        ctl.add_network('office')
        assert ctl.status('office')['state'] == 'idle'
        ctl.set_desired('office', True)
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        with pytest.raises(RuntimeError): ctl.remove_inactive('office')
        ctl.set_desired('office', False)
        wait_for(lambda: ctl.status('office')['state'] == 'idle')
        ctl.remove_inactive('office')
        with pytest.raises(ValueError): ctl.status('office')
        ctl.add_network('office')
        assert ctl.status('office')['state'] == 'idle'
    finally:
        assert ctl.close(2)


def test_authorization_revoked_while_connected_tears_down_without_retry():
    class Revoked(Driver):
        def alive(self, slug, handle):
            raise AuthorizationRejected('revoked secret')
    driver = Revoked()
    ctl = TunnelController({'office': True}, driver, delays=(.01,), health_interval=.01)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'blocked')
        assert ctl.status('office')['desired'] is False
        time.sleep(.05)
        assert len(driver.started) == 1 and len(driver.disconnected) == 1
    finally:
        assert ctl.close(2)


def test_application_tunnel_rpc_is_privileged_redacted_and_nonblocking():
    import json
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_protocol import response_for, response_for_unprivileged
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState, NetworkProfile
    class Backend:
        def __init__(self): self.value = None
        def read(self): return self.value
        def write(self, raw): self.value = raw
        def write_durable(self, raw): self.value = raw
    state = ClientState(auto_connect=False)
    state.networks['office'] = NetworkProfile(slug='office', member_id=1, agent_token='private-agent-token',
                                              configs={'wireguard': {'config': 'private-key'}})
    driver = Driver()
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state), tunnel_driver=driver)
    def payload(method, **args):
        return json.dumps({'version': 1, 'method': method, **args}).encode()
    def request(method, **args):
        return json.loads(response_for(payload(method, **args), app.snapshot, application=app))
    try:
        assert 'set_tunnel_desired' in request('status')['capabilities']
        assert request('app_snapshot')['app']['networks'][0]['tunnel'] == {'state': 'idle', 'desired': False}
        assert not json.loads(response_for_unprivileged(payload('set_tunnel_desired', slug='office', enabled=True), app.snapshot))['ok']
        for args in ({'slug': '../bad', 'enabled': True}, {'slug': 'office', 'enabled': 1},
                     {'slug': 'office', 'enabled': True, 'command': 'evil'}):
            assert not request('set_tunnel_desired', **args)['ok']
        assert request('set_tunnel_desired', slug='office', enabled=True)['ok']
        wait_for(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'connected')
        assert not request('set_network_protocol', slug='office', protocol='wireguard')['ok']
        assert not request('set_network_office', slug='office', changes={'office_mode': False})['ok']
        assert not request('remove_inactive_network', slug='office')['ok']
        assert 'private-agent-token' not in str(app.snapshot()) and 'private-key' not in str(app.snapshot())
        assert request('set_tunnel_desired', slug='office', enabled=False)['ok']
        wait_for(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'idle')
        assert request('remove_inactive_network', slug='office')['ok']
    finally:
        app.close()
    assert len(driver.disconnected) == 1


def test_controller_is_absent_from_normal_application():
    import json
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.service_protocol import response_for
    from cslvpn_client.settings import ClientState
    class Backend:
        value = None
        def read(self): return self.value
        def write(self, raw): self.value = raw
    app = ServiceApplication(ServiceProfileStore(Backend(), ClientState))
    try:
        status = json.loads(response_for(b'{"version":1,"method":"status"}', app.snapshot, application=app))
        assert 'set_tunnel_desired' not in status['capabilities']
        result = response_for(b'{"version":1,"method":"set_tunnel_desired","slug":"office","enabled":true}', app.snapshot, application=app)
        assert not json.loads(result)['ok']
    finally:
        app.close()


def test_cli_control_only_via_service(monkeypatch, capsys):
    from cslvpn_client import cli, service_pipe, service_presence
    calls = []
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    monkeypatch.setattr(service_presence, 'service_registered', lambda: True)
    monkeypatch.setattr(cli, 'ClientCore', lambda *a, **k: (_ for _ in ()).throw(AssertionError('local core')))
    monkeypatch.setattr(service_pipe, 'query_status', lambda: {'service': 'running', 'capabilities': ['app_snapshot', 'set_tunnel_desired']})
    monkeypatch.setattr(service_pipe, 'query_application_snapshot', lambda: {'networks': [
        {'slug': 'office', 'name': 'Office', 'vpn_ip': '10.93.0.4', 'protocol': 'wireguard',
         'enrolled': True, 'tunnel': {'state': 'connected', 'desired': True}}], 'truncated': False})
    def command(slug, enabled):
        calls.append((slug, enabled))
        return {'state': 'connecting' if enabled else 'disconnecting', 'desired': enabled}
    monkeypatch.setattr(service_pipe, 'set_service_tunnel_desired', command)
    assert cli.main(['connect', '--network', 'office']) == 0
    assert calls == [('office', True)] and 'handshake не проверен' in capsys.readouterr().out
    assert cli.main(['disconnect', '--all']) == 0
    assert calls[-1] == ('office', False)
    assert cli.main(['connect', '--protocol', 'l2tp-ipsec']) == 2
    assert cli.main(['--json', 'status']) == 0
    assert '"state": "connected"' in capsys.readouterr().out


def test_disabling_auto_reconnect_cancels_waiting_recovery_but_not_manual_connect():
    driver = Driver()
    ctl = TunnelController({'office': True}, driver, delays=(.4,), health_interval=.01)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        driver.alive_value = False
        wait_for(lambda: ctl.status('office')['state'] == 'retrying')
        ctl.set_auto_reconnect(False)
        assert ctl.status('office') == {'state': 'error', 'desired': False}
        driver.alive_value = True
        time.sleep(.45)
        assert len(driver.started) == 1
        ctl.set_desired('office', True)
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        assert len(driver.started) == 2
    finally:
        assert ctl.close(2)


def test_disabling_auto_reconnect_during_cleanup_still_removes_owned_handle():
    entered, gate = threading.Event(), threading.Event()
    class SlowDown(Driver):
        def disconnect(self, slug, handle):
            entered.set()
            gate.wait(2)
            super().disconnect(slug, handle)
    driver = SlowDown()
    ctl = TunnelController({'office': True}, driver, delays=(.01,), health_interval=.01)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        driver.alive_value = False
        assert entered.wait(1)
        ctl.set_auto_reconnect(False)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'error')
        assert len(driver.disconnected) == 1 and len(driver.started) == 1
        assert ctl.status('office')['desired'] is False
    finally:
        gate.set()
        assert ctl.close(2)


def test_disabling_auto_reconnect_during_retry_in_flight_blocks_next_retry():
    entered, gate = threading.Event(), threading.Event()
    class SlowRetry(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            if len(self.started) == 2:
                entered.set()
                gate.wait(2)
                raise TemporaryTunnelError('network unavailable')
            return object()
    driver = SlowRetry()
    ctl = TunnelController({'office': True}, driver, delays=(.02,), health_interval=.01)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        driver.alive_value = False
        assert entered.wait(1)
        ctl.set_auto_reconnect(False)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'error')
        time.sleep(.06)
        assert len(driver.started) == 2
        assert len(driver.disconnected) == 1
        assert ctl.status('office')['desired'] is False
    finally:
        gate.set()
        assert ctl.close(2)


def test_verified_recovery_cleans_owned_handle_before_one_reconnect():
    events = []
    class Recorded(Driver):
        def connect(self, slug, cancel):
            events.append('connect')
            return super().connect(slug, cancel)
        def disconnect(self, slug, handle):
            events.append('disconnect')
            super().disconnect(slug, handle)
    ctl = TunnelController({'office': True}, Recorded(), delays=(.01,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        assert ctl.request_verified_recovery('office') is True
        assert ctl.request_verified_recovery('office') is False
        wait_for(lambda: len(events) == 3 and ctl.status('office')['state'] == 'connected')
        assert events == ['connect', 'disconnect', 'connect']
    finally:
        assert ctl.close(2)


def test_verified_recovery_never_restarts_manual_disconnect_or_when_disabled():
    driver = Driver()
    ctl = TunnelController({'office': True}, driver, health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        ctl.set_auto_reconnect(False)
        assert ctl.request_verified_recovery('office') is False
        ctl.set_desired('office', False)
        wait_for(lambda: ctl.status('office')['state'] == 'idle')
        ctl.set_auto_reconnect(True)
        assert ctl.request_verified_recovery('office') is False
        assert len(driver.started) == 1
        with pytest.raises(ValueError):
            ctl.request_verified_recovery('unknown')
    finally:
        assert ctl.close(2)


def test_manual_disconnect_during_verified_recovery_wins():
    entered, gate = threading.Event(), threading.Event()
    class SlowDown(Driver):
        def disconnect(self, slug, handle):
            entered.set()
            gate.wait(2)
            super().disconnect(slug, handle)
    driver = SlowDown()
    ctl = TunnelController({'office': True}, driver, delays=(.01,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        assert ctl.request_verified_recovery('office')
        assert entered.wait(1)
        ctl.set_desired('office', False)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'idle')
        time.sleep(.05)
        assert len(driver.started) == 1 and len(driver.disconnected) == 1
    finally:
        gate.set()
        assert ctl.close(2)


def test_disable_auto_reconnect_during_verified_recovery_cleans_without_restarting():
    entered, gate = threading.Event(), threading.Event()
    class SlowDown(Driver):
        def disconnect(self, slug, handle):
            entered.set()
            gate.wait(2)
            super().disconnect(slug, handle)
    driver = SlowDown()
    ctl = TunnelController({'office': True}, driver, delays=(.01,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        assert ctl.request_verified_recovery('office')
        assert entered.wait(1)
        ctl.set_auto_reconnect(False)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'error')
        time.sleep(.05)
        assert len(driver.started) == 1 and len(driver.disconnected) == 1
    finally:
        gate.set()
        assert ctl.close(2)


def test_pause_cleans_up_and_resume_restores_only_desired_networks():
    driver = Driver()
    ctl = TunnelController({'one': True, 'two': True}, driver, health_interval=10)
    try:
        wait_for(lambda: len(driver.started) == 2)
        wait_for(lambda: all(ctl.status(s)['state'] == 'connected' for s in ('one', 'two')))
        ctl.set_paused(True)
        wait_for(lambda: len(driver.disconnected) == 2)
        wait_for(lambda: ctl.status('one')['state'] == 'idle' and ctl.status('two')['state'] == 'idle')
        assert ctl.status('one')['desired'] and ctl.status('two')['desired']
        assert ctl.request_verified_recovery('one') is False
        ctl.set_desired('two', False)
        time.sleep(.05)
        assert len(driver.started) == 2
        ctl.set_paused(False)
        wait_for(lambda: ctl.status('one')['state'] == 'connected')
        assert driver.started.count('one') == 2
        assert driver.started.count('two') == 1 and not ctl.status('two')['desired']
    finally:
        assert ctl.close(2)


def test_pause_cancels_late_connect_and_holds_until_resume():
    entered, gate = threading.Event(), threading.Event()
    class Slow(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            if len(self.started) == 1:
                entered.set(); gate.wait(2)
                assert cancel.is_set()
            return len(self.started)
    driver = Slow()
    ctl = TunnelController({'office': True}, driver, health_interval=10)
    try:
        assert entered.wait(1)
        ctl.set_paused(True)
        gate.set()
        wait_for(lambda: len(driver.disconnected) == 1)
        time.sleep(.05)
        assert driver.started == ['office']
        assert ctl.status('office') == {'state': 'idle', 'desired': True}
        ctl.set_paused(False)
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        assert driver.started == ['office', 'office']
    finally:
        gate.set()
        assert ctl.close(2)


def test_pause_never_skips_failed_cleanup_and_manual_connect_waits():
    class FailOnce(Driver):
        attempts = 0
        def disconnect(self, slug, handle):
            self.attempts += 1
            if self.attempts == 1: raise OSError('temporary')
            super().disconnect(slug, handle)
    driver = FailOnce()
    ctl = TunnelController({'office': True, 'other': False}, driver, delays=(.05,), health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
        ctl.set_paused(True)
        ctl.set_desired('other', True)
        wait_for(lambda: len(driver.disconnected) == 1)
        assert driver.attempts == 2 and driver.started == ['office']
        assert ctl.status('other') == {'state': 'idle', 'desired': True}
        ctl.set_paused(False)
        wait_for(lambda: ctl.status('other')['state'] == 'connected')
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
    finally:
        assert ctl.close(2)


def test_pause_does_not_restore_blocked_network():
    class Denied(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            raise AuthorizationRejected()
    driver = Denied()
    ctl = TunnelController({'office': True}, driver, health_interval=10)
    try:
        wait_for(lambda: ctl.status('office')['state'] == 'blocked')
        ctl.set_paused(True)
        ctl.set_paused(False)
        time.sleep(.05)
        assert ctl.status('office') == {'state': 'blocked', 'desired': False}
        assert driver.started == ['office']
        with pytest.raises(ValueError): ctl.set_paused(1)
    finally:
        assert ctl.close(2)


def test_initial_pause_prevents_any_autoconnect_before_worker_start():
    driver = Driver()
    ctl = TunnelController({'office': True}, driver, initial_paused=True, health_interval=10)
    try:
        time.sleep(.05)
        assert driver.started == []
        assert ctl.status('office') == {'state': 'idle', 'desired': True}
        ctl.set_paused(False)
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
    finally:
        assert ctl.close(2)
    with pytest.raises(ValueError):
        TunnelController({'office': True}, Driver(), initial_paused=1)


def test_pause_cannot_turn_pending_permanent_cleanup_error_into_reconnect():
    from cslvpn_client.service_tunnels import TunnelCleanupRequired
    entered, gate = threading.Event(), threading.Event()
    class CleanupAfterPermanent(Driver):
        def connect(self, slug, cancel):
            self.started.append(slug)
            raise TunnelCleanupRequired('owned', retry=False)
        def disconnect(self, slug, handle):
            entered.set(); gate.wait(2)
            super().disconnect(slug, handle)
    driver = CleanupAfterPermanent()
    ctl = TunnelController({'office': True}, driver, health_interval=10)
    try:
        assert entered.wait(1)
        ctl.set_paused(True)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'error')
        ctl.set_paused(False)
        time.sleep(.05)
        assert len(driver.started) == 1 and len(driver.disconnected) == 1
        assert ctl.status('office')['desired'] is False
    finally:
        gate.set()
        assert ctl.close(2)


def test_authorization_denial_during_pause_stays_blocked_on_resume():
    entered, gate = threading.Event(), threading.Event()
    class SlowDenial(Driver):
        def alive(self, slug, handle):
            entered.set(); gate.wait(2)
            raise AuthorizationRejected()
    driver = SlowDenial()
    ctl = TunnelController({'office': True}, driver, health_interval=.01)
    try:
        assert entered.wait(1)
        ctl.set_paused(True)
        gate.set()
        wait_for(lambda: ctl.status('office')['state'] == 'blocked')
        assert ctl.status('office')['desired'] is False and len(driver.disconnected) == 1
        ctl.set_paused(False)
        time.sleep(.05)
        assert len(driver.started) == 1 and ctl.status('office')['state'] == 'blocked'
    finally:
        gate.set()
        assert ctl.close(2)
