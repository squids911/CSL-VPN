"""Experimental SCM binary. Not included in the installer yet."""
import sys
import subprocess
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


def ci_wireguard_storage_worker(stop, ready):
    """CI only: exercise LocalSystem DPAPI/ACL without creating a VPN."""
    import ctypes as c
    import winreg
    from ctypes import wintypes as w
    from cslvpn_client.service_wireguard_windows import WindowsWireGuardPlatform, _Blob, _api

    path = r'SOFTWARE\CSL\VPN-Service\WireGuardStorageCIOnly'
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
    platform = None
    name = 'cslv-' + 'c1' * 10
    try:
        platform = WindowsWireGuardPlatform()
        if not platform.available(name):
            raise RuntimeError('CI tunnel name already in use')
        actual_query = platform._query
        state = {'installed': False}
        command = subprocess.list2cmdline([str(platform.exe), '/tunnelservice', str(platform._path(name))])
        def query(item):
            return (command, 4) if state['installed'] else actual_query(item)
        def simulate(*args):
            if args[0] == '/installtunnelservice': state['installed'] = True
            elif args[0] == '/uninstalltunnelservice': state['installed'] = False
            else: raise AssertionError('unexpected command')
        platform._query, platform._run = query, simulate
        secret = 'CI-only-secret-not-a-real-key'
        platform.install(name, secret)
        raw = platform._path(name).read_bytes()
        if secret.encode() in raw: raise AssertionError('plaintext written to disk')
        k, _ = _api()
        crypt = c.WinDLL('crypt32', use_last_error=True)
        crypt.CryptUnprotectData.argtypes = [c.POINTER(_Blob), c.POINTER(w.LPWSTR), c.c_void_p,
                                            c.c_void_p, c.c_void_p, w.DWORD, c.POINTER(_Blob)]
        crypt.CryptUnprotectData.restype = w.BOOL
        buf = (c.c_ubyte * len(raw)).from_buffer_copy(raw)
        source, target, desc = _Blob(len(raw), buf), _Blob(), w.LPWSTR()
        if not crypt.CryptUnprotectData(c.byref(source), c.byref(desc), None, None, None, 1, c.byref(target)):
            raise OSError(c.get_last_error(), 'DPAPI decryption failed')
        try:
            if desc.value != name or c.string_at(target.data, target.size) != secret.encode():
                raise AssertionError('invalid DPAPI contents')
        finally:
            k.LocalFree(c.cast(target.data, c.c_void_p))
            k.LocalFree(c.cast(desc, c.c_void_p))
        if not platform.alive(name): raise AssertionError('service command verification failed')
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, 'ok')
        ready()
        stop.wait()
        platform.uninstall(name)
        platform.remove_config(name)
    except Exception as exc:
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, type(exc).__name__ + ': ' + str(exc)[:200])
        raise
    finally:
        key.Close()


if __name__ == "__main__":
    if "--ci-wireguard-storage" in sys.argv[1:]:
        selected = ci_wireguard_storage_worker
    elif "--ci-simulated-tunnels" in sys.argv[1:]:
        selected = ci_simulated_tunnel_worker
    elif "--ci-isolated-core" in sys.argv[1:]:
        selected = isolated_ci_worker
    elif "--experimental-managed-core" in sys.argv[1:]:
        selected = experimental_managed_worker
    else:
        selected = worker
    raise SystemExit(dispatch(selected))
