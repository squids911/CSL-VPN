"""Read-only routing decision tests: fake service and no network activity."""
import importlib.util
from pathlib import Path

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_live_route.py'
spec = importlib.util.spec_from_file_location('home_live_route', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def snapshot():
    return {'truncated': False, 'networks': [{'protocol': 'wireguard', 'vpn_ip': '10.23.45.2',
            'network_cidr': '10.23.45.0/24', 'tunnel': {'state': 'connected'}}]}


def test_ping_sent_only_after_route_matches():
    calls = []
    def route(client, target):
        calls.append(('route', client, target))
        return 'match'
    def ping(target):
        calls.append(('ping', target))
        return 'success'
    assert mod.check(snapshot(), route, ping) == ('match', 'success')
    assert calls == [('route', '10.23.45.2', '10.23.45.1'), ('ping', '10.23.45.1')]


def test_different_or_unknown_route_never_pings():
    def forbidden(*args): raise AssertionError('must not send ping')
    assert mod.check(snapshot(), lambda *_: 'different', forbidden) == ('different', 'not-run')
    assert mod.check(snapshot(), lambda *_: 'unknown', forbidden) == ('unknown', 'not-run')
    assert mod.check(snapshot(), lambda *_: 'unexpected', forbidden) == ('unknown', 'not-run')


def test_rejects_ambiguous_and_nonprivate_networks():
    def forbidden(*args): raise AssertionError('must not query route or ping')
    for value in (None, {}, {'networks': []}, {'truncated': True, 'networks': snapshot()['networks']},
                  {'truncated': False, 'networks': snapshot()['networks'] * 2}):
        assert mod.check(value, forbidden, forbidden) == ('unknown', 'not-run')
    for key, value in [('vpn_ip', '10.23.45.1'), ('vpn_ip', '10.23.46.1'),
                       ('network_cidr', '0.0.0.0/0'), ('network_cidr', '10.23.45.0/31'),
                       ('network_cidr', '8.8.8.0/24'), ('protocol', 'l2tp-ipsec')]:
        snap = snapshot()
        snap['networks'][0][key] = value
        assert mod.check(snap, forbidden, forbidden) == ('unknown', 'not-run')


def test_failed_ping_is_not_mistaken_for_route_failure():
    assert mod.check(snapshot(), lambda *_: 'match', lambda *_: 'failed') == ('match', 'failed')
