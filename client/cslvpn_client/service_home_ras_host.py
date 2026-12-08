"""Status-only test-service host, not a real RAS test or installation entry point.

This isolates only SCM and pipe naming. There is deliberately no executable
registration, profile/journal access, credential handling or RAS dial. Running
it as a service requires a separately reviewed, protected installation method.
"""
from __future__ import annotations

from .service_home_ras_plan import make_plan
from .service_host import dispatch
from .service_pipe import run_pipe


def run_status_service(test_id, *, _dispatch=dispatch, _run_pipe=run_pipe):
    """Start a status-only SCM worker under a validated independent test ID.

    This function itself does not register or create a Windows service. The
    private injection arguments exist to test the orchestration without SCM.
    """
    if test_id is None:
        raise ValueError('explicit HOME test identity required')
    plan = make_plan(test_id)

    def worker(stop, ready):
        _run_pipe(stop, ready=ready, _home_ras_test_id=plan.test_id)

    return _dispatch(worker, _home_ras_test_id=plan.test_id)
