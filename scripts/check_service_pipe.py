"""Run as an elevated user on Windows while experimental SCM service is running."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client.service_pipe import query_status

for attempt in range(60):
    try:
        status = query_status()
        break
    except OSError:
        if attempt == 59:
            raise
        time.sleep(0.2)
assert status == {"ok": True, "version": 1, "service": "running", "capabilities": ["status"]}
print("Authenticated local health channel: OK")
