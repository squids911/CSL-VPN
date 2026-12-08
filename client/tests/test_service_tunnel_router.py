from types import SimpleNamespace
import pytest
from cslvpn_client.service_tunnel_router import ProtocolTunnelRouter
from cslvpn_client.service_tunnels import TunnelCleanupRequired, PermanentTunnelError


class Driver:
    def __init__(self): self.events = []; self.fail = False
    def recover(self): self.events.append('recover')
    def connect(self, slug, cancel):
        if self.fail: raise TunnelCleanupRequired('partial', retry=True)
        return 'connected'
    def disconnect(self, slug, h): self.events.append(('disconnect', slug, h))
    def alive(self, slug, h): return h == 'connected'


def test_routing_cleanup_uses_original_driver_even_if_profile_changes():
    current = SimpleNamespace(protocol='l2tp-ipsec')
    ras, wg = Driver(), Driver()
    router = ProtocolTunnelRouter(lambda _: current, {'l2tp-ipsec': ras, 'softether-l2tp': ras, 'wireguard': wg})
    router.recover()
    assert ras.events == ['recover'] and wg.events == ['recover']
    h = router.connect('office', None)
    current.protocol = 'wireguard'
    assert router.alive('office', h)
    router.disconnect('office', h)
    assert ras.events[-1] == ('disconnect', 'office', 'connected')


def test_partial_failure_retains_right_driver_for_cleanup():
    driver = Driver(); driver.fail = True
    router = ProtocolTunnelRouter(lambda _: SimpleNamespace(protocol='l2tp-ipsec'), {'l2tp-ipsec': driver})
    with pytest.raises(TunnelCleanupRequired) as e: router.connect('office', None)
    assert e.value.retry
    router.disconnect('office', e.value.handle)
    assert driver.events == [('disconnect', 'office', 'partial')]


def test_unsupported_protocol_fails_without_side_effects():
    d = Driver()
    router = ProtocolTunnelRouter(lambda _: SimpleNamespace(protocol='sstp'), {'wireguard': d})
    with pytest.raises(PermanentTunnelError): router.connect('office', None)
    assert not d.events
