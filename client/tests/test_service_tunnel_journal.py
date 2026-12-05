import threading

import pytest

from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal, _decode


class Backend:
    def __init__(self): self.value = None
    def read(self): return self.value
    def write_durable(self, raw): self.value = raw


def test_intent_flushed_before_use_and_reloaded_after_restart():
    backend = Backend()
    journal = TunnelOwnershipJournal(backend)
    name = journal.reserve('office', available=lambda _: True)
    assert name.startswith('cslv-') and len(name) == 25
    assert _decode(backend.value) == {'office': name}
    reopened = TunnelOwnershipJournal(backend)
    assert reopened.entries() == {'office': name}
    with pytest.raises(RuntimeError): reopened.reserve('office', available=lambda _: True)
    with pytest.raises(RuntimeError): reopened.release('office', 'cslv-' + 'a' * 20)
    reopened.release('office', name)
    assert TunnelOwnershipJournal(backend).entries() == {}


def test_uncertain_flush_poisoned_until_reopen_and_never_drops_intent():
    class Uncertain(Backend):
        def write_durable(self, raw):
            self.value = raw
            raise OSError('flush outcome unknown')
    backend = Uncertain()
    journal = TunnelOwnershipJournal(backend)
    with pytest.raises(OSError): journal.reserve('office', available=lambda _: True)
    with pytest.raises(RuntimeError): journal.entries()
    assert 'office' in TunnelOwnershipJournal(backend).entries()


@pytest.mark.parametrize('raw', [b'', b'{}', b'{"version":true,"entries":{}}',
    b'{"version":1,"entries":{"../x":"cslv-00000000000000000000"}}',
    b'{"version":1,"entries":{"x":"other"}}', b'{"version":1,"version":1,"entries":{}}', b'x' * 2049])
def test_corruption_fails_closed(raw):
    with pytest.raises(ValueError): _decode(raw)


def test_concurrent_reservations_cannot_collide_or_drop_each_other():
    backend = Backend()
    journal = TunnelOwnershipJournal(backend)
    threads = [threading.Thread(target=journal.reserve, args=('n' + str(i),), kwargs={'available': lambda _: True}) for i in range(8)]
    for thread in threads: thread.start()
    for thread in threads: thread.join()
    entries = TunnelOwnershipJournal(backend).entries()
    assert len(entries) == 8 and len(set(entries.values())) == 8
    with pytest.raises(RuntimeError): journal.reserve('overflow', available=lambda _: True)


def test_collision_and_failed_scm_query_never_claim_foreign_service(monkeypatch):
    import cslvpn_client.service_tunnel_journal as module
    backend = Backend()
    journal = TunnelOwnershipJournal(backend)
    names = iter(['a' * 20, 'b' * 20])
    monkeypatch.setattr(module.secrets, 'token_hex', lambda _: next(names))
    taken = 'cslv-' + 'a' * 20
    name = journal.reserve('office', available=lambda candidate: candidate != taken)
    assert name == 'cslv-' + 'b' * 20 and journal.entries() == {'office': name}
    def unavailable(_name): raise OSError('SCM unavailable')
    monkeypatch.setattr(module.secrets, 'token_hex', lambda _: 'c' * 20)
    with pytest.raises(OSError): journal.reserve('home', available=unavailable)
    assert journal.entries() == {'office': name}
