"""Inactive HOME RAS test planning. Does not create or authorize OS resources.

Separate names are necessary but do not establish isolation. In particular,
Windows RAS, the SYSTEM phonebook, service lease and IPC are shared resources.
This module never touches them, supplies no elevated entry point, and cannot
approve an actual test. Its sole use is generating a non-secret plan to review.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

_ID = re.compile(r'[0-9a-f]{32}\Z')


@dataclass(frozen=True)
class HomeRasPlan:
    # All fields are non-secret derived labels, not proof of OS ownership.
    test_id: str
    service_name: str
    pipe_name: str
    journal_path: str
    ras_entry: str


def make_plan(test_id=None):
    """Plan a fresh namespace; it is not reserved and must not be executed."""
    if test_id is None:
        test_id = secrets.token_hex(16)
    if type(test_id) is not str or not _ID.fullmatch(test_id):
        raise ValueError('invalid HOME RAS test identity')
    return HomeRasPlan(
        test_id=test_id,
        service_name='CslVpnHomeRasTest-' + test_id,
        pipe_name=r'\\.\pipe\CSL-VPN-Home-RAS-Test-' + test_id,
        journal_path='SOFTWARE\\CSL\\VPN-Home-RAS-Tests\\' + test_id + r'\Ownership',
        # RAS naming accepts 20 hex digits; collision checks remain mandatory.
        ras_entry='cslv-' + test_id[:20],
    )


def unresolved_blockers():
    """Fixed safety blockers; no inputs can convert this plan into consent."""
    return (
        'separate-service-host-and-verified-binary',
        'independent-authenticated-ipc',
        'isolated-durable-journal-and-acl',
        'isolated-phonebook-identity-and-cross-process-lock',
        'shared-rasman-and-route-impact',
        'bounded-native-calls-and-fail-closed-cleanup',
        'crash-and-reboot-recovery',
        'administrator-confirmation-and-execution-mechanism',
        'windows-vm-before-home',
    )


def require_actual_test_enabled():
    """No real-test entry point exists. Always fail closed, including on HOME."""
    raise RuntimeError('HOME RAS execution is not implemented or approved')
