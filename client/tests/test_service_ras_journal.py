import json
import pytest
from cslvpn_client.service_ras_journal import RasOwnershipJournal, recovery_action, _decode

GUID = 'a57c3e29-c48a-4cdc-b371-86749d2f1b10'
OTHER = '51c703d4-cc74-4f75-93d6-9a48678bf338'


class Backend:
    def __init__(self): self.raw = None; self.fail = False
    def read(self): return self.raw
    def write_durable(self, raw):
        self.raw = raw
        if self.fail: raise OSError('flush outcome unknown')


def test_every_os_side_effect_is_preceded_by_durable_transition():
    b = Backend(); j = RasOwnershipJournal(b)
    name = j.reserve('office', available=lambda _: True)
    assert RasOwnershipJournal(b).entries()['office']['phase'] == 'reserved'
    j.begin_create('office', name)
    assert RasOwnershipJournal(b).entries()['office']['phase'] == 'creating'
    j.created('office', name, GUID)
    assert RasOwnershipJournal(b).entries()['office']['guid'] == GUID
    j.begin_dial('office', name)
    assert RasOwnershipJournal(b).entries()['office']['phase'] == 'dialing'
    with pytest.raises(RuntimeError): j.release_if_absent('office', name, absent=lambda _: True)
    with pytest.raises(RuntimeError): j.stopped('office', name, verified_closed=lambda *_: False)
    j.stopped('office', name, verified_closed=lambda n, g: n == name and g == GUID)
    with pytest.raises(RuntimeError): j.release_if_absent('office', name, absent=lambda _: False)
    j.release_if_absent('office', name, absent=lambda _: True)
    assert RasOwnershipJournal(b).entries() == {}


def test_crash_recovery_fails_closed_for_ambiguous_creation_or_pending_dial():
    b = Backend(); j = RasOwnershipJournal(b)
    name = j.reserve('office', available=lambda _: True)
    r = j.entries()['office']
    assert recovery_action(r, present=False) == 'release'
    assert recovery_action(r, present=True, guid=GUID) == 'block'
    j.begin_create('office', name); r = j.entries()['office']
    assert recovery_action(r, present=True, guid=GUID) == 'block'
    assert recovery_action(r, present=False) == 'block'
    with pytest.raises(RuntimeError): j.release_if_absent('office', name, absent=lambda _: True)
    j.created('office', name, GUID); r = j.entries()['office']
    assert recovery_action(r, present=True, guid=GUID) == 'remove'
    assert recovery_action(r, present=True, guid=OTHER) == 'block'
    assert recovery_action(r, present=True) == 'block'
    j.begin_dial('office', name); r = j.entries()['office']
    assert recovery_action(r, present=False) == 'block'
    assert recovery_action(r, present=True, guid=GUID) == 'block'
    with pytest.raises(ValueError): recovery_action(r, present=None)


def test_journal_is_poisoned_when_flush_outcome_is_unknown():
    b = Backend(); j = RasOwnershipJournal(b)
    name = j.reserve('office', available=lambda _: True)
    b.fail = True
    with pytest.raises(OSError): j.begin_create('office', name)
    with pytest.raises(RuntimeError): j.entries()
    with pytest.raises(RuntimeError): j.release_if_absent('office', name, absent=lambda _: True)
    assert RasOwnershipJournal(b).entries()['office']['phase'] == 'creating'


def test_name_collision_and_duplicate_network_never_overwrite():
    b = Backend(); j = RasOwnershipJournal(b)
    with pytest.raises(RuntimeError): j.reserve('office', available=lambda _: False)
    assert b.raw is None
    name = j.reserve('office', available=lambda _: True)
    with pytest.raises(RuntimeError): j.reserve('office', available=lambda _: True)
    with pytest.raises(RuntimeError): j.begin_create('office', 'cslv-' + '0' * 20)
    assert j.entries()['office']['name'] == name


@pytest.mark.parametrize('raw', [b'{}', b'{"version":1,"version":1,"entries":{}}',
    b'{"version":true,"entries":{}}', b'{"version":1,"entries":{"x":{"name":"evil","phase":"reserved","guid":null}}}',
    b'{"version":1,"entries":{"x":{"name":"cslv-00000000000000000000","phase":"dialing","guid":null}}}'])
def test_corrupt_journal_is_never_silently_discarded(raw):
    with pytest.raises(ValueError): _decode(raw)


def test_other_runtime_must_not_bypass_ras_journal():
    from cslvpn_client.service_ras_journal import require_no_ras_ownership, _encode
    class Probe(Backend):
        def __init__(self, raw): self.raw = raw; self.closed = False
        def close(self): self.closed = True
    empty = Probe(None)
    require_no_ras_ownership(lambda: empty)
    assert empty.closed
    filled = Probe(_encode({'office': {'name': 'cslv-' + '1' * 20,
                                      'phase': 'dialing', 'guid': GUID}}))
    with pytest.raises(RuntimeError, match='requires recovery'):
        require_no_ras_ownership(lambda: filled)
    assert filled.closed
    corrupt = Probe(b'{')
    with pytest.raises(ValueError): require_no_ras_ownership(lambda: corrupt)
    assert corrupt.closed
