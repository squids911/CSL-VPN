"""Reject an attacker-owned pipe when the registered service is stopped."""
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client.service_pipe import query_status

program = "from cslvpn_client.service_pipe import run_pipe; import threading; run_pipe(threading.Event())"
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
    print("Spoofed service pipe rejected: OK")
finally:
    proc.terminate()
    proc.wait(timeout=10)
