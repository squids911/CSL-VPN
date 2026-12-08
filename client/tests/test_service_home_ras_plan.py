"""Inactive HOME test planning; no real services, files, registry or VPN."""
from dataclasses import FrozenInstanceError

import pytest

from cslvpn_client.core_lease import MUTEX_NAME
from cslvpn_client.service_home_ras_plan import make_plan, require_actual_test_enabled, unresolved_blockers
from cslvpn_client.service_host import SERVICE_NAME
from cslvpn_client.service_pipe import PIPE_NAME
from cslvpn_client.service_ras_journal import PATH as RAS_PATH


def test_plan_names_are_distinct_and_are_not_production_names():
    plan = make_plan('0123456789abcdef0123456789abcdef')
    assert plan.service_name == 'CslVpnHomeRasTest-0123456789abcdef0123456789abcdef'
    assert plan.service_name.lower() != SERVICE_NAME.lower()
    assert plan.pipe_name.lower() != PIPE_NAME.lower()
    assert not plan.journal_path.lower().startswith(RAS_PATH.lower())
    assert plan.ras_entry == 'cslv-0123456789abcdef0123'
    assert MUTEX_NAME not in str(plan)
    with pytest.raises(FrozenInstanceError):
        plan.service_name = SERVICE_NAME


@pytest.mark.parametrize('value', ['', 'a' * 31, 'a' * 33, 'G' * 32, 'A' * 32, 'a' * 31 + '/', 123, True])
def test_plan_rejects_untrusted_or_noncanonical_identifiers(value):
    with pytest.raises(ValueError):
        make_plan(value)


def test_plans_generate_independent_random_identities():
    plans = [make_plan() for _ in range(100)]
    assert len({p.test_id for p in plans}) == 100
    assert len({p.ras_entry for p in plans}) == 100


def test_no_plan_or_synthetic_evidence_authorizes_real_execution():
    plan = make_plan()
    assert plan.test_id
    assert 'isolated-phonebook-identity-and-cross-process-lock' in unresolved_blockers()
    assert 'crash-and-reboot-recovery' in unresolved_blockers()
    with pytest.raises(RuntimeError, match='not implemented or approved'):
        require_actual_test_enabled()
