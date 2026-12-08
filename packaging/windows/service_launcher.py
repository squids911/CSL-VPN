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
                        tunnel_driver=None, tunnel_driver_factory=None, initial_state=load_client_state):
    # A simulated tunnel driver is supplied only by the disposable CI mode.
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.service_profile import ServiceProfileStore, WindowsProfileBackend
    from cslvpn_client.service_runtime import ServiceApplication

    with WindowsCoreLease():
        profile = WindowsProfileBackend(path=registry_path)
        try:
            store = ServiceProfileStore(profile, initial_state)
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
                if tunnel_driver_factory is not None:
                    options['tunnel_driver_factory'] = tunnel_driver_factory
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


def experimental_wireguard_worker(stop, ready):
    # Explicit opt-in only until the real adapter/installer has passed CI.
    from cslvpn_client.service_profile import PROFILE_REG_PATH
    from cslvpn_client.service_enrollment import JOURNAL_PATH
    from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal, WindowsTunnelJournalBackend
    from cslvpn_client.service_owned_wireguard import OwnedWireGuardDriver
    from cslvpn_client.service_wireguard_windows import WindowsWireGuardPlatform
    from cslvpn_client.service_wireguard_api import WireGuardAccess
    from cslvpn_client.service_ras_journal import require_no_ras_ownership

    backend = None
    try:
        def factory(get_profile):
            nonlocal backend
            # The managed worker has already acquired the machine-wide lease.
            # Reading the journal before that point can observe stale intents.
            # An earlier experimental multi-protocol run may have left an
            # in-flight RAS call: never silently bypass its recovery policy.
            require_no_ras_ownership()
            backend = WindowsTunnelJournalBackend()
            journal = TunnelOwnershipJournal(backend)
            platform = WindowsWireGuardPlatform()
            access = WireGuardAccess(get_profile)
            return OwnedWireGuardDriver(journal, platform, lambda slug: get_profile(slug)[1],
                                        check_access=access.check, heartbeat=access.heartbeat)
        managed_core_worker(stop, ready, PROFILE_REG_PATH, JOURNAL_PATH,
                            local_readers=True, tunnel_driver_factory=factory)
    finally:
        if backend is not None:
            backend.close()


def experimental_multiprotocol_worker(stop, ready, *, clean_profile=False):
    """Experimental Setup-managed worker; not ready for a public release.

    A crash during RAS dial intentionally blocks recovery, including potentially
    after reboot, until boot identity and pending calls are safely handled.
    """
    from cslvpn_client.service_profile import PROFILE_REG_PATH
    from cslvpn_client.service_enrollment import JOURNAL_PATH
    from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal, WindowsTunnelJournalBackend
    from cslvpn_client.service_ras_journal import RasOwnershipJournal, WindowsRasJournalBackend
    from cslvpn_client.service_owned_wireguard import OwnedWireGuardDriver
    from cslvpn_client.service_owned_l2tp import OwnedL2tpDriver
    from cslvpn_client.service_wireguard_windows import WindowsWireGuardPlatform
    from cslvpn_client.service_l2tp_windows import WindowsSystemL2tpProfiles
    from cslvpn_client.service_tunnel_router import ProtocolTunnelRouter
    from cslvpn_client.service_wireguard_api import TunnelAccess
    from cslvpn_client.service_l2tp_config import parse_l2tp_config
    from cslvpn_client.service_sstp_config import parse_sstp_config

    backends = []
    try:
        def factory(get_profile):
            wg_backend = WindowsTunnelJournalBackend(); backends.append(wg_backend)
            ras_backend = WindowsRasJournalBackend(); backends.append(ras_backend)
            profile = lambda slug: get_profile(slug)[1]
            wg_access = TunnelAccess(get_profile, protocol='wireguard')
            native_access = TunnelAccess(get_profile, protocol='l2tp-ipsec')
            soft_access = TunnelAccess(get_profile, protocol='softether-l2tp')
            sstp_access = TunnelAccess(get_profile, protocol='softether-sstp')
            wg = OwnedWireGuardDriver(TunnelOwnershipJournal(wg_backend), WindowsWireGuardPlatform(), profile,
                                      check_access=wg_access.check, heartbeat=wg_access.heartbeat)
            def access_for(slug):
                return {'softether-l2tp': soft_access, 'softether-sstp': sstp_access,
                        'l2tp-ipsec': native_access}[profile(slug).protocol]
            def parse(profile_):
                return parse_sstp_config(profile_) if profile_.protocol == 'softether-sstp' else parse_l2tp_config(profile_)
            ras = OwnedL2tpDriver(RasOwnershipJournal(ras_backend), WindowsSystemL2tpProfiles(), profile,
                check_access=lambda slug: access_for(slug).check(slug),
                heartbeat=lambda slug: access_for(slug).heartbeat(slug), parser=parse)
            return ProtocolTunnelRouter(profile, {'wireguard': wg, 'l2tp-ipsec': ras,
                                        'softether-l2tp': ras, 'softether-sstp': ras})
        # Clean-profile mode is a distinct registered service command. It must
        # never open the legacy profile even if the protected store is absent.
        from cslvpn_client.settings import ClientState
        managed_core_worker(stop, ready, PROFILE_REG_PATH, JOURNAL_PATH,
                            local_readers=True, tunnel_driver_factory=factory,
                            initial_state=ClientState if clean_profile else load_client_state)
    finally:
        for backend in reversed(backends): backend.close()


def experimental_clean_profile_worker(stop, ready):
    experimental_multiprotocol_worker(stop, ready, clean_profile=True)


def ci_trace_ras_session(session):
    """CI-only, finite numeric diagnostics; never capture profile or credentials.

    Records *all* callbacks, not merely terminal events. This observes the
    real immediate-cancellation test; it must not alter the cancellation or
    decide that an unknown handle was cleaned up.
    """
    import threading
    import winreg
    lock = threading.Lock()
    info = {'CallbackCount': 0, 'CallbackState': 0xffffffff,
            'CallbackError': 0xffffffff, 'CallbackHandle': None,
            'StatusCount': 0, 'StatusResult': 0xffffffff,
            'HangupCount': 0, 'HangupResult': 0xffffffff}
    original_callback = session._callback
    @type(original_callback)
    def callback(callback_id, subentry, handle, message, state, error, extended):
        with lock:
            info['CallbackCount'] += 1
            info['CallbackState'], info['CallbackError'] = int(state), int(error)
            info['CallbackHandle'] = handle
        return original_callback(callback_id, subentry, handle, message, state, error, extended)
    session._callback = callback
    original_status = session._api.RasGetConnectStatusW
    original_hangup = session._api.RasHangUpW
    def status(*args):
        result = int(original_status(*args))
        with lock:
            info['StatusCount'] += 1
            info['StatusResult'] = result
        return result
    def hangup(*args):
        result = int(original_hangup(*args))
        with lock:
            info['HangupCount'] += 1
            info['HangupResult'] = result
        return result
    session._api.RasGetConnectStatusW = status
    session._api.RasHangUpW = hangup
    def save(key):
        with lock:
            values = dict(info)
        callback_handle = values.pop('CallbackHandle')
        values['CallbackHandleMatches'] = (0xffffffff if callback_handle is None else
                                          int(callback_handle == session._handle.value))
        values['DialError'] = int(session._dial_error)
        values['HandlePresent'] = int(bool(session._handle.value))
        values['StatusObserved'] = int(session._status_observed)
        values['HangupAccepted'] = int(session._hung_up)
        for field, value in values.items():
            winreg.SetValueEx(key, 'RasTrace' + field, 0, winreg.REG_DWORD, min(value, 0xffffffff))
    return save


def ci_real_l2tp_profile_worker(stop, ready):
    """CI-only: verify an all-user RAS profile and PSK under LocalSystem."""
    import ctypes as c
    import winreg
    from cslvpn_client.service_l2tp_config import L2tpConfig
    from cslvpn_client.service_l2tp_windows import WindowsL2tpProfiles, _Credentials, _ras
    path = r'SOFTWARE\CSL\VPN-Service\L2tpProfileCIOnly'
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY)
    name = 'cslv-' + 'c2' * 10
    platform, reserved, session = None, False, None
    try:
        platform = WindowsL2tpProfiles()
        if not platform.available(name): raise RuntimeError('CI profile already exists')
        reserved = True
        config = L2tpConfig('127.0.0.1', 'CI-fake-user', 'CI-fake-password',
                            'CI-fake-psk', ('198.18.81.0/24',))
        # The test uses fake credentials only. Capture Windows' diagnostic in
        # the isolated CI registry key, never in the production service.
        import cslvpn_client.service_l2tp_windows as l2tp_windows
        original_run = l2tp_windows.subprocess.run
        def diagnostic_run(*args, **kwargs):
            kwargs['stdout'] = l2tp_windows.subprocess.PIPE
            kwargs['stderr'] = l2tp_windows.subprocess.PIPE
            result = original_run(*args, **kwargs)
            if result.returncode:
                diagnostic = (result.stderr or b'').decode('utf-8', errors='replace')[:1000]
                raise RuntimeError('CI PowerShell failure: ' + diagnostic)
            return result
        l2tp_windows.subprocess.run = diagnostic_run
        try:
            platform.create(name, config)
        finally:
            l2tp_windows.subprocess.run = original_run
        # Observe the security gate without modifying the shared phonebook.
        # This feature is not wired to the production service; when enabled,
        # an unsafe ACL must block use, not be silently changed or accepted.
        try:
            platform.require_secure_phonebook()
            acl_status = 'secure'
        except PermissionError:
            acl_status = 'blocked'
        winreg.SetValueEx(key, 'AclStatus', 0, winreg.REG_SZ, acl_status)
        # Inspect the persisted public properties and routes independently of
        # the command result; no production credentials exist in this fixture.
        platform._run("$ErrorActionPreference='Stop'\ntry {\n"
            f"$p=Get-VpnConnection -Name '{name}' -AllUserConnection -ErrorAction Stop\n"
            "if (!$p.AllUserConnection -or !$p.SplitTunneling -or $p.TunnelType -ne 'L2tp' "
            "-or $p.EncryptionLevel -ne 'Required' -or $p.AuthenticationMethod -notcontains 'MSChapv2' "
            "-or $p.L2tpIPsecAuth -ne 'Psk' -or $p.RememberCredential) { throw 'invalid VPN properties' }\n"
            "if (@($p.Routes | Where-Object DestinationPrefix -eq '198.18.81.0/24').Count -ne 1) "
            "{ throw 'missing split route' }\nexit 0\n"
            "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }")
        credentials = _Credentials(); credentials.size = c.sizeof(credentials); credentials.mask = 0x10
        result = _ras().RasGetCredentialsW(str(platform.phonebook), name, c.byref(credentials))
        if result or not credentials.mask & 0x10 or not credentials.password:
            raise OSError(result, 'RAS PSK was not stored')
        if credentials.password == config.psk:
            raise AssertionError('RAS unexpectedly returned plaintext PSK')
        c.memset(c.byref(credentials), 0, c.sizeof(credentials))
        # Exercise an actual asynchronous RasDial and cancellation under SYSTEM;
        # no server is listening, so this is not a successful VPN handshake.
        import threading
        from cslvpn_client.service_ras_dial import RasDialSession, _DialParams, _Status
        if c.sizeof(c.c_void_p) == 8 and (c.sizeof(_DialParams), c.sizeof(_Status)) != (2112, 608):
            raise AssertionError('unexpected Windows RAS ABI')
        session = RasDialSession()
        save_trace = ci_trace_ras_session(session)
        session.start(str(platform.phonebook), name, config.username, config.password)
        try:
            cancel = threading.Event(); cancel.set()
            from cslvpn_client.service_tunnels import TemporaryTunnelError
            try:
                session.wait_connected(cancel, timeout=10)
                raise AssertionError('cancelled RAS dial unexpectedly connected')
            except TemporaryTunnelError:
                pass
        finally:
            try:
                session.close(timeout=15)
            finally:
                save_trace(key)
        platform.remove(name)
        reserved = False
        # Separate SYSTEM-user phonebook is evaluated only with fake secrets;
        # unlike the common all-user PBK it is not visible to interactive users.
        from cslvpn_client.service_l2tp_windows import WindowsSystemL2tpProfiles
        private = WindowsSystemL2tpProfiles()
        private_name = 'cslv-' + 'c3' * 10
        private_owned, private_session = False, None
        l2tp_windows.subprocess.run = diagnostic_run
        try:
            if not private.available(private_name): raise RuntimeError('CI SYSTEM VPN profile already exists')
            private_owned = True
            private.create(private_name, config)
            private.require_secure_phonebook()
            private_guid = private.identity(private_name)
            if not private_guid: raise AssertionError('SYSTEM RAS identity unavailable')
            private._run("$ErrorActionPreference='Stop'\ntry {\n"
                f"$p=Get-VpnConnection -Name '{private_name}' -ErrorAction Stop\n"
                "if ($p.AllUserConnection -or !$p.SplitTunneling -or $p.TunnelType -ne 'L2tp' "
                "-or $p.EncryptionLevel -ne 'Required' -or $p.AuthenticationMethod -notcontains 'MSChapv2' "
                "-or $p.L2tpIPsecAuth -ne 'Psk' -or $p.RememberCredential) { throw 'invalid private VPN properties' }\n"
                "if (@($p.Routes | Where-Object DestinationPrefix -eq '198.18.81.0/24').Count -ne 1) "
                "{ throw 'missing private split route' }\nexit 0\n"
                "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }")
            credentials = _Credentials(); credentials.size = c.sizeof(credentials); credentials.mask = 0x10
            try:
                result = _ras().RasGetCredentialsW(str(private.phonebook), private_name, c.byref(credentials))
                if result or not credentials.mask & 0x10 or not credentials.password or credentials.password == config.psk:
                    raise OSError(result, 'SYSTEM RAS PSK was not stored safely')
            finally:
                c.memset(c.byref(credentials), 0, c.sizeof(credentials))
            private_session = RasDialSession().start(str(private.phonebook), private_name, config.username, config.password)
            try:
                cancel = threading.Event(); cancel.set()
                try:
                    private_session.wait_connected(cancel, timeout=10)
                    raise AssertionError('cancelled SYSTEM RAS dial unexpectedly connected')
                except TemporaryTunnelError:
                    pass
            finally:
                private_session.close(timeout=15)
            private.remove_owned(private_name, private_guid)
            if private.identity(private_name) is not None: raise AssertionError('SYSTEM RAS profile still exists')
            private_owned = False
            winreg.SetValueEx(key, 'SystemPhonebook', 0, winreg.REG_SZ, 'ok')
        finally:
            l2tp_windows.subprocess.run = original_run
            if private_owned and (private_session is None or private_session.closed()):
                try: private.remove(private_name)
                except Exception: pass
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, 'ok')
        ready()
        stop.wait()
    except Exception as exc:
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, type(exc).__name__ + ': ' + str(exc)[:1000])
        raise
    finally:
        if reserved and platform is not None and (session is None or session.closed()):
            try: platform.remove(name)
            except Exception: pass
        key.Close()


def ci_real_l2tp_application_worker(stop, ready):
    """CI-only service runtime, IPC and three real RAS attempts; no VPN server."""
    import winreg
    import socket
    import threading
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.settings import ClientState, NetworkProfile
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.service_ras_journal import RasOwnershipJournal, WindowsRasJournalBackend
    from cslvpn_client.service_l2tp_windows import WindowsSystemL2tpProfiles
    from cslvpn_client.service_owned_l2tp import OwnedL2tpDriver
    from cslvpn_client.service_tunnel_router import ProtocolTunnelRouter
    from cslvpn_client.service_l2tp_config import parse_l2tp_config
    from cslvpn_client.service_sstp_config import parse_sstp_config

    class MemoryBackend:
        def __init__(self): self.raw = None
        def read(self): return self.raw
        def write(self, raw): self.raw = raw
        def write_durable(self, raw): self.raw = raw

    state = ClientState(server='http://127.0.0.1:1', auto_connect=True)
    for slug, protocol, octet in (('native', 'l2tp-ipsec', 81), ('soft', 'softether-l2tp', 82),
                                  ('sstp', 'softether-sstp', 83)):
        if protocol == 'softether-sstp':
            config = '[SSTP]\nServer=127.0.0.1:4443\nUsername=CI-user\nPassword=CI-password\nTLSVerify=1\nHub=hub\n'
        else:
            config = '[L2TP]\nServer=127.0.0.1\nUsername=CI-user@hub\nPassword=CI-password\nPreSharedKey=CI-psk\n'
        state.networks[slug] = NetworkProfile(slug=slug, name=slug, member_id=1, agent_token='CI-fake-token',
            protocol=protocol, vpn_ip=f'198.18.{octet}.2', network_cidr=f'198.18.{octet}.0/24',
            auto_connect=True, configs={protocol: {'config': config}})
    path = r'SOFTWARE\CSL\VPN-Service\L2tpApplicationCIOnly'
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY)
    # CI-only loopback listener proves that native RAS uses the configured
    # non-default TCP port. It is NOT an SSTP server and sends no credentials.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    done = threading.Event()
    listener_thread = None
    try:
        listener.bind(('127.0.0.1', 4443))
        listener.listen(1)
        listener.settimeout(.2)
        def accept_probe():
            while not done.is_set():
                try: conn, _ = listener.accept()
                except socket.timeout: continue
                except OSError: return
                with conn:
                    winreg.SetValueEx(key, 'SstpTcpReached', 0, winreg.REG_DWORD, 1)
                    return
        listener_thread = threading.Thread(target=accept_probe, daemon=True)
        listener_thread.start()
        with WindowsCoreLease():
            backend = WindowsRasJournalBackend(path=path + r'\Journal')
            try:
                journal, platform = RasOwnershipJournal(backend), WindowsSystemL2tpProfiles()
                original_start = platform.start
                def start(session, name, config):
                    if hasattr(config, 'server'):
                        # Verify Windows actually retained the non-default port,
                        # split routes, credentials policy and SSTP tunnel type.
                        platform._run("$ErrorActionPreference='Stop'\ntry {\n"
                            f"$p=Get-VpnConnection -Name '{name}' -ErrorAction Stop\n"
                            "if ($p.AllUserConnection -or !$p.SplitTunneling -or $p.TunnelType -ne 'Sstp' "
                            "-or $p.ServerAddress -ne '127.0.0.1:4443' -or $p.EncryptionLevel -ne 'Required' "
                            "-or $p.AuthenticationMethod -notcontains 'MSChapv2' -or $p.RememberCredential) "
                            "{ throw 'invalid SSTP properties' }\n"
                            "if (@($p.Routes | Where-Object DestinationPrefix -eq '198.18.83.0/24').Count -ne 1) "
                            "{ throw 'missing SSTP split route' }\nexit 0\n"
                            "} catch { exit 1 }")
                    original_start(session, name, config)
                    slugs = [slug for slug, record in journal.entries().items() if record['name'] == name]
                    if len(slugs) != 1: raise RuntimeError('CI RAS attempt ownership mismatch')
                    if slugs[0] == 'sstp':
                        # CI-only numeric diagnosis: no server, username, password,
                        # or exception text. Retrying isn't evidence of TCP reach.
                        original_wait = session.wait_connected
                        def traced_wait(cancel, timeout=60.0):
                            try:
                                return original_wait(cancel, timeout=timeout)
                            except Exception as exc:
                                try:
                                    with session._state_lock:
                                        terminal = session._terminal
                                    state = session._status()
                                    from cslvpn_client.service_ras_dial import _Status
                                    import ctypes as c
                                    raw_status = _Status(); raw_status.size = c.sizeof(raw_status)
                                    handle_exists = bool(session._handle.value)
                                    raw_result = int(session._api.RasGetConnectStatusW(session._handle, c.byref(raw_status))) if handle_exists else 0xffffffff
                                    reasons = {'RAS dial failed': 1, 'RAS dial cancelled': 2,
                                               'RAS dial timed out': 3, 'RAS authentication rejected': 4}
                                    fields = {'SstpRasReason': reasons.get(str(exc), 0),
                                              'SstpRasHandle': int(handle_exists),
                                              'SstpRasRawStatus': raw_result,
                                              'SstpRasDialError': int(session._dial_error),
                                              'SstpRasCallbackState': int(terminal[0]) if terminal else 0xffffffff,
                                              'SstpRasCallbackError': int(terminal[1]) if terminal else 0xffffffff,
                                              'SstpRasStatusState': int(state[0]) if state else 0xffffffff,
                                              'SstpRasStatusError': int(state[1]) if state else 0xffffffff}
                                    for field, value in fields.items():
                                        winreg.SetValueEx(key, field, 0, winreg.REG_DWORD, value)
                                except Exception:
                                    pass  # diagnostics cannot change cleanup behavior
                                raise
                        session.wait_connected = traced_wait
                    winreg.SetValueEx(key, 'Attempt-' + slugs[0], 0, winreg.REG_DWORD, 1)
                platform.start = start
                def factory(get_profile):
                    profile = lambda slug: get_profile(slug)[1]
                    def parse(p):
                        return parse_sstp_config(p) if p.protocol == 'softether-sstp' else parse_l2tp_config(p)
                    driver = OwnedL2tpDriver(journal, platform, profile, parser=parse)
                    return ProtocolTunnelRouter(profile, {'l2tp-ipsec': driver, 'softether-l2tp': driver,
                                                          'softether-sstp': driver})
                app = ServiceApplication(ServiceProfileStore(MemoryBackend(), lambda: state), tunnel_driver_factory=factory)
                try:
                    run_pipe(stop, snapshot_provider=app.snapshot, ready=ready, application=app)
                finally:
                    app.close()
                if journal.entries(): raise RuntimeError('CI RAS journal not empty after shutdown')
                winreg.SetValueEx(key, 'StoppedCleanly', 0, winreg.REG_DWORD, 1)
            finally:
                backend.close()
    finally:
        done.set()
        listener.close()
        if listener_thread is not None: listener_thread.join(2)
        key.Close()


def ci_real_l2tp_driver_worker(stop, ready):
    """CI-only LocalSystem journal + actual RAS create/cancel/cleanup."""
    import threading
    import winreg
    from types import SimpleNamespace
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.service_ras_journal import RasOwnershipJournal, WindowsRasJournalBackend
    from cslvpn_client.service_l2tp_windows import WindowsSystemL2tpProfiles
    from cslvpn_client.service_owned_l2tp import OwnedL2tpDriver
    from cslvpn_client.service_tunnels import TemporaryTunnelError, TunnelCleanupRequired
    keypath = r'SOFTWARE\CSL\VPN-Service\L2tpDriverCIOnly'
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, keypath, 0,
                             winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY)
    try:
        with WindowsCoreLease():
            backend = WindowsRasJournalBackend(path=keypath + r'\Journal')
            try:
                journal = RasOwnershipJournal(backend)
                platform = WindowsSystemL2tpProfiles()
                profile = SimpleNamespace(enrolled=True, protocol='l2tp-ipsec', office_mode=False,
                    configs={'l2tp-ipsec': {'config': '[L2TP]\nServer=127.0.0.1\nUsername=CI-user\n'
                       'Password=CI-password\nPreSharedKey=CI-psk\nAuthType=MSCHAPv2\n'}},
                    vpn_ip='198.18.81.2', network_cidr='198.18.81.0/24', extra_routes='')
                driver = OwnedL2tpDriver(journal, platform, lambda _: profile)
                driver.recover()
                cancel = threading.Event()
                old_create, old_start = platform.create, platform.start
                seen = []
                def create(name, config):
                    record = journal.entries()['ci']
                    if record['name'] != name or record['phase'] != 'creating':
                        raise AssertionError('create did not have durable intent')
                    seen.append(name)
                    old_create(name, config)
                def start(session, name, config):
                    record = journal.entries()['ci']
                    if record['name'] != name or record['phase'] != 'dialing' or not record['guid']:
                        raise AssertionError('dial did not have durable intent and identity')
                    old_start(session, name, config)
                    cancel.set()
                platform.create, platform.start = create, start
                ready()
                try:
                    driver.connect('ci', cancel)
                    raise AssertionError('cancelled RAS call returned success')
                except TemporaryTunnelError:
                    pass
                except TunnelCleanupRequired as exc:
                    try: driver.disconnect('ci', exc.handle)
                    except Exception: pass
                    raise
                if len(seen) != 1 or journal.entries() or platform.identity(seen[0]) is not None:
                    raise AssertionError('RAS ownership cleanup incomplete')
                winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, 'ok')
                stop.wait()
            finally:
                backend.close()
    except Exception as exc:
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, type(exc).__name__ + ': ' + str(exc)[:1000])
        raise
    finally:
        key.Close()


def ci_real_wireguard_application_worker(stop, ready):
    """CI only: service runtime/IPC plus a real loopback test adapter."""
    import base64
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.settings import ClientState, NetworkProfile
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal, WindowsTunnelJournalBackend
    from cslvpn_client.service_owned_wireguard import OwnedWireGuardDriver
    from cslvpn_client.service_wireguard_windows import WindowsWireGuardPlatform

    class MemoryBackend:
        def __init__(self): self.raw = None
        def read(self): return self.raw
        def write(self, raw): self.raw = raw
        def write_durable(self, raw): self.raw = raw

    private = base64.b64encode(bytes(range(1, 33))).decode()
    public = base64.b64encode(bytes(range(33, 65))).decode()
    config = (f'[Interface]\nPrivateKey = {private}\nAddress = 198.18.81.2/32\n'
              f'[Peer]\nPublicKey = {public}\nAllowedIPs = 198.18.81.0/24\n'
              'Endpoint = 127.0.0.1:51821\nPersistentKeepalive = 25\n')
    state = ClientState(server='http://127.0.0.1:1', auto_connect=True)
    state.networks['ci'] = NetworkProfile(slug='ci', member_id=1, agent_token='CI-fake-token',
        vpn_ip='198.18.81.2', network_cidr='198.18.81.0/24', auto_connect=True,
        configs={'wireguard': {'config': config}})
    with WindowsCoreLease():
        backend = WindowsTunnelJournalBackend(path=r'SOFTWARE\CSL\VPN-Service\WireGuardRealJournalCIOnly')
        try:
            journal, platform = TunnelOwnershipJournal(backend), WindowsWireGuardPlatform()
            def factory(profile):
                return OwnedWireGuardDriver(journal, platform, lambda slug: profile(slug)[1])
            app = ServiceApplication(ServiceProfileStore(MemoryBackend(), lambda: state),
                                     tunnel_driver_factory=factory)
            try:
                run_pipe(stop, snapshot_provider=app.snapshot, ready=ready, application=app)
            finally:
                app.close()
        finally:
            backend.close()


def ci_real_wireguard_worker(stop, ready):
    """Disposable CI VM only: create an isolated real WireGuard adapter."""
    import base64
    import os
    import threading
    import winreg
    from types import SimpleNamespace
    from cslvpn_client.core_lease import WindowsCoreLease
    from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal, WindowsTunnelJournalBackend
    from cslvpn_client.service_owned_wireguard import OwnedWireGuardDriver
    from cslvpn_client.service_wireguard_windows import WindowsWireGuardPlatform

    path = r'SOFTWARE\CSL\VPN-Service\WireGuardRealCIOnly'
    journal_path = r'SOFTWARE\CSL\VPN-Service\WireGuardRealJournalCIOnly'
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0,
                             winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY)
    try:
        with WindowsCoreLease():
            backend = WindowsTunnelJournalBackend(path=journal_path)
            try:
                journal = TunnelOwnershipJournal(backend)
                platform = WindowsWireGuardPlatform()
                private = base64.b64encode(bytes(range(1, 33))).decode()
                public = base64.b64encode(bytes(range(33, 65))).decode()
                config = (f'[Interface]\nPrivateKey = {private}\nAddress = 198.18.81.2/32\n'
                          f'[Peer]\nPublicKey = {public}\nAllowedIPs = 198.18.81.0/24\n'
                          'Endpoint = 127.0.0.1:51821\nPersistentKeepalive = 25\n')
                profile = SimpleNamespace(enrolled=True, protocol='wireguard',
                    configs={'wireguard': {'config': config}}, vpn_ip='198.18.81.2',
                    network_cidr='198.18.81.0/24', office_mode=False, office_host='10.254.100.252')
                driver = OwnedWireGuardDriver(journal, platform, lambda _: profile)
                driver.recover()
                handle = driver.connect('ci', threading.Event())
                winreg.SetValueEx(key, 'TunnelName', 0, winreg.REG_SZ, handle.name)
                winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, 'ok')
                try:
                    crash = winreg.QueryValueEx(key, 'CrashOnce')[0]
                except FileNotFoundError:
                    crash = 0
                ready()
                if crash == 1:
                    winreg.SetValueEx(key, 'CrashOnce', 0, winreg.REG_DWORD, 0)
                    winreg.FlushKey(key)
                    stop.wait(2)
                    os._exit(99)  # intentional abrupt crash; CI restart must clean the intent
                stop.wait()
                driver.disconnect('ci', handle)
            finally:
                backend.close()
    except Exception as exc:
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, type(exc).__name__ + ': ' + str(exc)[:1000])
        raise
    finally:
        key.Close()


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
        platform._query = query
        platform._create_service = lambda _: state.update(installed=True)
        platform._delete_service = lambda _: state.update(installed=False)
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
        winreg.SetValueEx(key, 'Result', 0, winreg.REG_SZ, type(exc).__name__ + ': ' + str(exc)[:1000])
        raise
    finally:
        key.Close()


def installer_command(operation):
    """Private Setup.exe helper, with no arbitrary executable/service names."""
    from cslvpn_client.service_setup import ServiceSetup
    from cslvpn_client.service_setup_windows import WindowsServiceSetup
    clean_profile = operation in ('--setup-prepare-clean-profile', '--setup-install-clean-profile')
    setup = ServiceSetup(WindowsServiceSetup(), clean_profile=clean_profile)
    if operation in ('--setup-prepare', '--setup-prepare-clean-profile'):
        setup.prepare()
    elif operation in ('--setup-install', '--setup-install-clean-profile'):
        # Only the installed service binary may register itself.
        from pathlib import Path
        if Path(sys.executable).resolve() != setup._platform.exe.resolve():
            raise RuntimeError('incorrect service executable')
        setup.install()
    elif operation == '--setup-uninstall':
        setup.uninstall()
    else:
        raise ValueError('invalid installer operation')


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in {'--setup-prepare', '--setup-install', '--setup-uninstall',
                                                '--setup-prepare-clean-profile', '--setup-install-clean-profile'}:
        try:
            installer_command(sys.argv[1])
        except Exception as exc:
            # Fixed, non-secret code for the legacy ACL guard; never include
            # paths, profile contents or arbitrary exception text in Setup.
            from cslvpn_client.service_setup import UnsafeLegacyProfile
            if sys.argv[1] == '--setup-prepare' and isinstance(exc, UnsafeLegacyProfile):
                raise SystemExit(20)
            raise SystemExit(1)
        raise SystemExit(0)
    if "--ci-l2tp-app" in sys.argv[1:]:
        selected = ci_real_l2tp_application_worker
    elif "--ci-l2tp-driver" in sys.argv[1:]:
        selected = ci_real_l2tp_driver_worker
    elif "--ci-l2tp-profile" in sys.argv[1:]:
        selected = ci_real_l2tp_profile_worker
    elif "--ci-real-wireguard-app" in sys.argv[1:]:
        selected = ci_real_wireguard_application_worker
    elif "--ci-real-wireguard" in sys.argv[1:]:
        selected = ci_real_wireguard_worker
    elif "--ci-wireguard-storage" in sys.argv[1:]:
        selected = ci_wireguard_storage_worker
    elif "--ci-simulated-tunnels" in sys.argv[1:]:
        selected = ci_simulated_tunnel_worker
    elif "--ci-isolated-core" in sys.argv[1:]:
        selected = isolated_ci_worker
    elif "--experimental-multiprotocol-clean-profile" in sys.argv[1:]:
        selected = experimental_clean_profile_worker
    elif "--experimental-multiprotocol" in sys.argv[1:]:
        selected = experimental_multiprotocol_worker
    elif "--experimental-wireguard" in sys.argv[1:]:
        selected = experimental_wireguard_worker
    elif "--experimental-managed-core" in sys.argv[1:]:
        selected = experimental_managed_worker
    else:
        selected = worker
    raise SystemExit(dispatch(selected))
