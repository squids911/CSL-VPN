"""Reject an attacker-owned pipe when the registered service is stopped."""
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client.service_pipe import query_status

program = "from cslvpn_client.service_pipe import run_pipe; import threading; run_pipe(threading.Event(), _test_default_owner=True)"
env = dict(os.environ)
env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "client")
proc = subprocess.Popen([sys.executable, "-c", program], env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            query_status(timeout=0.5)
        except PermissionError as exc:
            if "not owned by the running" in str(exc):
                break
            raise
        except OSError as exc:
            if exc.errno not in (2, 231):
                raise
            time.sleep(0.05)
        else:
            raise AssertionError("Unauthenticated process impersonated the service")
    else:
        raise AssertionError("Spoof pipe never reached the client verification check")
    # Check owner verification independently: SCM rejection alone would not
    # catch an owner-check regression. This pipe is owned by the test user.
    from cslvpn_client.service_pipe import _win, _verify_pipe_owner, PIPE_NAME, PIPE_CLIENT_ACCESS
    import ctypes as c
    kernel, advapi = _win()
    deadline = time.monotonic() + 3
    while True:
        handle = kernel.CreateFileW(PIPE_NAME, PIPE_CLIENT_ACCESS, 0, None, 3, 0, None)
        if handle != c.c_void_p(-1).value or c.get_last_error() != 231 or time.monotonic() >= deadline:
            break
        kernel.WaitNamedPipeW(PIPE_NAME, 100)
    if handle == c.c_void_p(-1).value:
        raise OSError(c.get_last_error(), 'cannot open spoof pipe for owner test')
    try:
        try:
            _verify_pipe_owner(handle, kernel, advapi)
        except PermissionError:
            pass
        else:
            raise AssertionError('Attacker-owned pipe passed owner verification')
    finally:
        kernel.CloseHandle(handle)
    print("Spoofed service pipe and non-SYSTEM pipe owner rejected: OK")
finally:
    proc.terminate()
    proc.wait(timeout=10)
