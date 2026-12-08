"""Unwired HOME RAS control host; Windows RAS factory remains disabled.

Installing a service is intentionally outside this module. Before any real
execution, the binary, parent directories, SYSTEM ACL, shared phonebook and
crash recovery must be reviewed, and elevation agreed with the user.
"""
from __future__ import annotations

import time

from .service_home_ras_control import HomeRasController
from .service_home_ras_plan import make_plan
from .service_host import dispatch
from .service_pipe import run_pipe


def run_control_service(test_id, *, _dispatch=dispatch, _run_pipe=run_pipe,
                        _controller_factory=HomeRasController, _wait=time.sleep):
    if test_id is None:
        raise ValueError('explicit HOME test identity required')
    plan = make_plan(test_id)
    controller = _controller_factory(plan.test_id)

    def worker(stop, ready):
        try:
            _run_pipe(stop, ready=ready, _home_ras_test_id=plan.test_id,
                      _home_ras_handler=controller)
        finally:
            try:
                controller.stop()
            except BaseException:
                # Unknown cleanup scheduling is never evidence of closure.
                pass
            while True:
                try:
                    if controller.shutdown_safe() is True:
                        break
                except BaseException:
                    pass
                # SCM STOP_PENDING is preferable to releasing an unresolved
                # native owner. Process termination/reboot still needs recovery.
                # Retry only cleanup, never the VPN connection, and retain the
                # owner on any unknown result.
                try:
                    _wait(5.0)
                    controller.stop()
                except BaseException:
                    pass

    return _dispatch(worker, _home_ras_test_id=plan.test_id)
