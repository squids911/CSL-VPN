import pytest
from cslvpn_client.service_setup import ServiceSetup, SetupError


class Platform:
    def __init__(self, state=None):
        self.state, self.calls, self.foreign, self.clients = state, [], False, False
    def validate_paths(self, *, before_copy): self.calls.append(('paths', before_copy))
    def legacy_client_running(self): self.calls.append('clients'); return self.clients
    def service_state(self): self.calls.append('query'); return self.state
    def require_owned_service(self):
        self.calls.append('owner')
        if self.foreign: raise PermissionError('foreign service')
    def stop_service(self): self.calls.append('stop'); self.state = 'stopped'
    def create_service(self): self.calls.append('create'); self.state = 'stopped'
    def configure_service(self): self.calls.append('configure')
    def start_service(self): self.calls.append('start'); self.state = 'running'
    def cleanup_tunnels(self): self.calls.append('cleanup')
    def delete_service(self): self.calls.append('delete'); self.state = None


def test_fresh_install_and_uninstall():
    p = Platform(); setup = ServiceSetup(p)
    setup.prepare(); setup.install(); setup.uninstall()
    assert p.state is None
    assert p.calls == [('paths', True), 'clients', 'query', 'clients', ('paths', False),
                       'clients', 'query', 'create', 'start', 'query', 'owner', 'stop', 'cleanup', 'delete']


def test_upgrade_stops_our_service_before_replacing_and_restarts_after():
    p = Platform('running'); setup = ServiceSetup(p)
    setup.prepare()
    assert p.state == 'stopped' and p.calls.index('owner') < p.calls.index('stop')
    setup.install()
    assert p.state == 'running' and 'configure' in p.calls and 'create' not in p.calls


def test_foreign_service_is_never_stopped_or_deleted():
    p = Platform('running'); p.foreign = True; setup = ServiceSetup(p)
    for operation in (setup.prepare, setup.install, setup.uninstall):
        with pytest.raises(PermissionError): operation()
    assert p.state == 'running' and 'stop' not in p.calls and 'delete' not in p.calls


def test_old_client_blocks_install_before_any_service_change():
    p = Platform('running'); p.clients = True; setup = ServiceSetup(p)
    with pytest.raises(SetupError): setup.prepare()
    with pytest.raises(SetupError): setup.install()
    assert p.state == 'running' and 'stop' not in p.calls and 'create' not in p.calls


def test_failed_stop_never_deletes_registration():
    p = Platform('running')
    def failure(): raise OSError('still stopping')
    p.stop_service = failure
    with pytest.raises(OSError): ServiceSetup(p).uninstall()
    assert p.state == 'running' and 'delete' not in p.calls


def test_failed_tunnel_cleanup_prevents_service_removal():
    p = Platform('stopped')
    def failure(): raise OSError('tunnel still active')
    p.cleanup_tunnels = failure
    with pytest.raises(OSError): ServiceSetup(p).uninstall()
    assert p.state == 'stopped' and 'delete' not in p.calls
