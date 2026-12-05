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

def managed_core_worker(stop, ready, registry_path, enrollment_path=None, *, local_readers=False,
                        tunnel_driver=None):
    # A simulated tunnel driver is supplied only by the disposable CI mode.
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.service_profile import ServiceProfileStore, WindowsProfileBackend
    from cslvpn_client.service_runtime import ServiceApplication

    with WindowsCoreLease():
        profile = WindowsProfileBackend(path=registry_path)
        try:
            store = ServiceProfileStore(profile, load_client_state)
            journal_backend = None
            try:
                if enrollment_path is not None:
                    from cslvpn_client.service_enrollment import EnrollmentJournal, WindowsEnrollmentBackend
                    journal_backend = WindowsEnrollmentBackend(path=enrollment_path)
                    journal = EnrollmentJournal(journal_backend)
                else:
                    journal = None
                options = {}
                if journal is not None:
                    options['enrollment_journal'] = journal
                if tunnel_driver is not None:
                    options['tunnel_driver'] = tunnel_driver
                application = ServiceApplication(store, **options)
                try:
                    # Reader policy is independent of enrollment support.
                    # Only isolated CI explicitly opts into broader access.
                    run_pipe(stop, snapshot_provider=application.snapshot, ready=ready,
                             application=application, local_readers=local_readers)
                finally:
                    application.close()
            finally:
                if journal_backend is not None:
                    journal_backend.close()
        finally:
            profile.close()


def isolated_ci_worker(stop, ready):
    # Never use the real profile key in CI.
    managed_core_worker(stop, ready, r"SOFTWARE\CSL\VPN-Service\CoreCIOnly",
                        r"SOFTWARE\CSL\VPN-Service\EnrollmentCoreCIOnly", local_readers=True)


def ci_simulated_tunnel_worker(stop, ready):
    # This explicitly named test mode does not perform real tunnel operations.
    from cslvpn_client.service_tunnel_simulation import SimulatedTunnelDriver
    managed_core_worker(stop, ready, r"SOFTWARE\CSL\VPN-Service\TunnelCoreCIOnly",
                        r"SOFTWARE\CSL\VPN-Service\TunnelEnrollmentCIOnly",
                        local_readers=True, tunnel_driver=SimulatedTunnelDriver())


def experimental_managed_worker(stop, ready):
    # Explicit developer-only opt-in; not registered by Setup and not ready for
    # deployment. Older client versions must be stopped before migration.
    from cslvpn_client.service_profile import PROFILE_REG_PATH
    from cslvpn_client.service_enrollment import JOURNAL_PATH
    managed_core_worker(stop, ready, PROFILE_REG_PATH, JOURNAL_PATH)


if __name__ == "__main__":
    if "--ci-simulated-tunnels" in sys.argv[1:]:
        selected = ci_simulated_tunnel_worker
    elif "--ci-isolated-core" in sys.argv[1:]:
        selected = isolated_ci_worker
    elif "--experimental-managed-core" in sys.argv[1:]:
        selected = experimental_managed_worker
    else:
        selected = worker
    raise SystemExit(dispatch(selected))
