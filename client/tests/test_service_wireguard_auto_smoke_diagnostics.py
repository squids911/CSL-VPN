"""Sanitization tests for the disposable WG auto smoke, not a VPN test."""
import importlib.util
from pathlib import Path

import pytest


path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke-wireguard-auto.py'
spec = importlib.util.spec_from_file_location('ci_wg_auto_smoke', path)
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


def test_diagnostic_exposes_only_known_outcomes(capsys):
    smoke.report_candidates('public', ['timeout', 'verified', 'secret-key'], 3)
    out = capsys.readouterr().out
    assert 'outcomes=timeout,verified,invalid; attempts=3' in out
    assert 'secret' not in out
    with pytest.raises(ValueError):
        smoke.report_candidates('secret-phase', [], 0)
    assert 'secret' not in capsys.readouterr().out
