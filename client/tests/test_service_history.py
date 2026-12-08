from datetime import datetime

import pytest

from cslvpn_client.service_history import SessionHistory


def test_changes_only_bounded_and_no_untrusted_values():
    history = SessionHistory(clock=lambda: datetime(2026, 1, 1, 2, 3, 4), limit=2)
    assert history.observe('idle')
    assert not history.observe('idle')
    assert history.observe('started')
    assert history.observe('private-token')
    assert len(history.lines()) == 2
    assert 'handshake не проверен' in history.lines()[0]
    assert 'private-token' not in str(history.lines())
    assert all(x.startswith('02:03:04') for x in history.lines())
    history.clear()
    assert history.lines() == () and history.observe('unknown')


def test_invalid_settings_are_rejected():
    for limit in (0, 101, True):
        with pytest.raises(ValueError): SessionHistory(limit=limit)
    with pytest.raises(ValueError): SessionHistory(clock=lambda: None).observe('idle')
