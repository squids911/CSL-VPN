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

def managed_core_worker(stop, ready, registry_path, enrollment_path=None):
    # No tunnel or automatic network operation is enabled yet.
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
                application = ServiceApplication(store, enrollment_journal=journal) if journal is not None else ServiceApplication(store)
                try:
                    # Broader local read-only access is enabled in isolated CI
                    # only; deployment policy and GUI control are unfinished.
                    if enrollment_path is not None:
                        run_pipe(stop, snapshot_provider=application.snapshot, ready=ready,
                                 application=application, local_readers=True)
                    else:
                        run_pipe(stop, snapshot_provider=application.snapshot, ready=ready, application=application)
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
                        r"SOFTWARE\CSL\VPN-Service\EnrollmentCoreCIOnly")


def experimental_managed_worker(stop, ready):
    # Explicit developer-only opt-in; not registered by Setup and not ready for
    # deployment. Older client versions must be stopped before migration.
    from cslvpn_client.service_profile import PROFILE_REG_PATH
    managed_core_worker(stop, ready, PROFILE_REG_PATH)


if __name__ == "__main__":
    if "--ci-isolated-core" in sys.argv[1:]:
        selected = isolated_ci_worker
    elif "--experimental-managed-core" in sys.argv[1:]:
        selected = experimental_managed_worker
    else:
        selected = worker
    raise SystemExit(dispatch(selected))
