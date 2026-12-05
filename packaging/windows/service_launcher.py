"""Experimental SCM lifecycle binary. Not included in the installer yet."""
from cslvpn_client.service_host import dispatch
from cslvpn_client.service_pipe import run_pipe
from cslvpn_client.service_app import application_snapshot
from cslvpn_client.service_preferences import Preferences, WindowsRegistryBackend


def worker(stop):
    backend = WindowsRegistryBackend()
    try:
        run_pipe(stop, snapshot_provider=application_snapshot, preferences=Preferences(backend))
    finally:
        backend.close()

if __name__ == "__main__":
    raise SystemExit(dispatch(worker))
