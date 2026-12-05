"""Experimental SCM binary. Not included in the installer yet."""
import sys
from cslvpn_client.service_host import dispatch
from cslvpn_client.service_pipe import run_pipe
from cslvpn_client.service_app import application_snapshot, load_client_state
from cslvpn_client.service_preferences import Preferences, WindowsRegistryBackend, initial_preferences


def worker(stop, ready):
    backend = WindowsRegistryBackend()
    try:
        prefs = Preferences(backend, initial=lambda: initial_preferences(load_client_state()))
        run_pipe(stop, snapshot_provider=application_snapshot, preferences=prefs, ready=ready)
    finally:
        backend.close()

def isolated_ci_worker(stop, ready):
    # Separate, disposable key and no tunnel operations. Never enabled in Setup.
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.service_profile import ServiceProfileStore, WindowsProfileBackend
    from cslvpn_client.service_runtime import ServiceApplication

    with WindowsCoreLease():
        profile = WindowsProfileBackend(path=r"SOFTWARE\CSL\VPN\ProfileCoreCIOnly")
        try:
            store = ServiceProfileStore(profile, load_client_state)
            application = ServiceApplication(store)
            try:
                run_pipe(stop, snapshot_provider=application.snapshot, ready=ready, application=application)
            finally:
                application.close()
        finally:
            profile.close()


if __name__ == "__main__":
    selected = isolated_ci_worker if "--ci-isolated-core" in sys.argv[1:] else worker
    raise SystemExit(dispatch(selected))
