"""Experimental Windows named-pipe transport, restricted to SYSTEM and admins.

This exposes health, a redacted snapshot and limited settings. The isolated
CI core adds strictly typed application and per-network autoconnect settings.
The pipe is not installed by Setup while the service remains experimental.
"""
from __future__ import annotations

import ctypes as c
import json
import threading
import time
from ctypes import wintypes as w

from .service_protocol import MAX_MESSAGE, PROTOCOL_VERSION, response_for, response_for_unprivileged

PIPE_NAME = r"\\.\pipe\CSL-VPN-Service-v1"
# Protected DACL; no inherited permissions. Ordinary/non-elevated users cannot
# talk to the LocalSystem process. FILE_FLAG_FIRST_PIPE_INSTANCE prevents a
# different process from squatting on the name before the service starts.
PIPE_SDDL = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)"
# A separate HOME test control pipe permits elevated administrators and SYSTEM,
# while its high integrity label blocks medium/low-integrity writers. Unlike
# local_readers this policy never grants access to ordinary authenticated users.
PIPE_SDDL_HOME_CONTROL = PIPE_SDDL + "S:(ML;;NW;;;HI)"
# CI-only opt-in: authenticated local users may connect, but an impersonated
# token check enforces a strict, read-only method allowlist in the server.
# PIPE_REJECT_REMOTE_CLIENTS is mandatory even with this DACL.
# A SYSTEM-created pipe otherwise inherits a SYSTEM integrity label and the
# mandatory integrity policy denies writes from a medium-integrity desktop.
# Medium is intentional: low-integrity/sandboxed processes cannot write.
PIPE_SDDL_LOCAL_READERS = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120183;;;AU)S:(ML;;NW;;;ME)"
# Read/write data, read attributes (also required by CreateFile), write pipe
# mode, READ_CONTROL for owner verification, and SYNCHRONIZE; deliberately exclude
# FILE_CREATE_PIPE_INSTANCE (0x4), included in the generic-write mapping.
PIPE_CLIENT_ACCESS = 0x00120183


class SecurityAttributes(c.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", c.c_void_p), ("inherit", w.BOOL)]


def _win():
    if not hasattr(c, "WinDLL"):
        raise RuntimeError("Windows named pipes are only available on Windows")
    kernel = c.WinDLL("kernel32", use_last_error=True)
    advapi = c.WinDLL("advapi32", use_last_error=True)
    kernel.CreateNamedPipeW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD,
                                      w.DWORD, w.DWORD, c.POINTER(SecurityAttributes)]
    kernel.CreateNamedPipeW.restype = w.HANDLE
    kernel.ConnectNamedPipe.argtypes = [w.HANDLE, c.c_void_p]
    kernel.ConnectNamedPipe.restype = w.BOOL
    kernel.DisconnectNamedPipe.argtypes = [w.HANDLE]
    kernel.DisconnectNamedPipe.restype = w.BOOL
    kernel.ReadFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    kernel.ReadFile.restype = w.BOOL
    kernel.WriteFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    kernel.WriteFile.restype = w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    kernel.LocalFree.argtypes = [c.c_void_p]
    kernel.LocalFree.restype = c.c_void_p
    kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD,
                                   w.DWORD, w.HANDLE]
    kernel.CreateFileW.restype = w.HANDLE
    kernel.WaitNamedPipeW.argtypes = [w.LPCWSTR, w.DWORD]
    kernel.WaitNamedPipeW.restype = w.BOOL
    kernel.SetNamedPipeHandleState.argtypes = [w.HANDLE, c.POINTER(w.DWORD), c.c_void_p, c.c_void_p]
    kernel.SetNamedPipeHandleState.restype = w.BOOL
    kernel.GetNamedPipeServerProcessId.argtypes = [w.HANDLE, c.POINTER(w.DWORD)]
    kernel.GetNamedPipeServerProcessId.restype = w.BOOL
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    advapi.OpenSCManagerW.argtypes = [w.LPCWSTR, w.LPCWSTR, w.DWORD]
    advapi.OpenSCManagerW.restype = w.HANDLE
    advapi.OpenServiceW.argtypes = [w.HANDLE, w.LPCWSTR, w.DWORD]
    advapi.OpenServiceW.restype = w.HANDLE
    advapi.QueryServiceStatusEx.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]
    advapi.QueryServiceStatusEx.restype = w.BOOL
    advapi.CloseServiceHandle.argtypes = [w.HANDLE]
    advapi.CloseServiceHandle.restype = w.BOOL
    advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)]
    advapi.OpenProcessToken.restype = w.BOOL
    advapi.GetTokenInformation.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]
    advapi.GetTokenInformation.restype = w.BOOL
    advapi.ConvertStringSidToSidW.argtypes = [w.LPCWSTR, c.POINTER(c.c_void_p)]
    advapi.ConvertStringSidToSidW.restype = w.BOOL
    advapi.EqualSid.argtypes = [c.c_void_p, c.c_void_p]
    advapi.EqualSid.restype = w.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
    return kernel, advapi


def _pipe_identity(home_ras_test_id=None):
    """Derive both endpoints together; arbitrary paths or service names forbidden."""
    if home_ras_test_id is None:
        return PIPE_NAME, 'CslVpnClient'
    from .service_home_ras_plan import make_plan
    plan = make_plan(home_ras_test_id)
    return plan.pipe_name, plan.service_name


def run_pipe(stop: threading.Event, snapshot_provider=None, preferences=None, ready=None,
             application=None, local_readers=False, _test_default_owner=False,
             *, _home_ras_test_id=None, _home_ras_handler=None) -> None:
    """Serve serial queries until stopped; no unbounded blocking calls.

    The private HOME namespace is groundwork only: this does not install a
    service, authorize a test, isolate RAS, or supply a test-service host.
    """
    pipe_name, _service_name = _pipe_identity(_home_ras_test_id)
    if _home_ras_handler is not None:
        # Never attach the HOME credential protocol to production IPC, a pipe
        # with broader local-reader ACLs, a spoof test, or an application RPC.
        from .service_home_ras_control import HomeRasController
        if (_home_ras_test_id is None or local_readers or _test_default_owner
                or any(x is not None for x in (snapshot_provider, preferences, application))
                or type(_home_ras_handler) is not HomeRasController
                or _home_ras_handler._id != _home_ras_test_id):
            raise ValueError('invalid HOME test pipe configuration')
    kernel, advapi = _win()
    descriptor = c.c_void_p()
    sddl = (PIPE_SDDL_HOME_CONTROL if _home_ras_handler is not None else
            PIPE_SDDL_LOCAL_READERS if local_readers else PIPE_SDDL)
    # Used exclusively by the spoof regression test, never by the service.
    if _test_default_owner:
        sddl = sddl.removeprefix('O:SY')
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, c.byref(descriptor), None
    ):
        raise OSError(c.get_last_error(), "cannot create pipe security descriptor")
    try:
        sa = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
        # DUPLEX | FIRST_PIPE_INSTANCE, MESSAGE | READMODE_MESSAGE | NOWAIT |
        # REJECT_REMOTE_CLIENTS. One instance with small bounded messages.
        handle = kernel.CreateNamedPipeW(pipe_name, 0x3 | 0x80000, 0x4 | 0x2 | 0x1 | 0x8,
                                         1, MAX_MESSAGE, MAX_MESSAGE, 0, c.byref(sa))
    finally:
        kernel.LocalFree(descriptor)
    if handle == c.c_void_p(-1).value:
        raise OSError(c.get_last_error(), "cannot create restricted named pipe")
    try:
        if ready is not None and not stop.is_set():
            ready()
        while not stop.is_set():
            connected = kernel.ConnectNamedPipe(handle, None)
            error = 0 if connected else c.get_last_error()
            if not connected and error == 536:  # ERROR_PIPE_LISTENING
                stop.wait(0.05)
                continue
            if not connected and error != 535:  # ERROR_PIPE_CONNECTED
                if error == 232:  # client disconnected before ConnectNamedPipe
                    kernel.DisconnectNamedPipe(handle)
                    continue
                raise OSError(error, "named pipe connection failed")
            try:
                _serve_one(kernel, handle, stop, snapshot_provider, preferences, application,
                           advapi if local_readers else None, _home_ras_handler)
            finally:
                kernel.DisconnectNamedPipe(handle)
    finally:
        kernel.CloseHandle(handle)


def _serve_one(kernel, handle, stop: threading.Event, snapshot_provider=None, preferences=None,
               application=None, authorize_advapi=None, home_ras_handler=None) -> None:
    buffer = c.create_string_buffer(MAX_MESSAGE)
    read = w.DWORD()
    deadline = time.monotonic() + 3.0
    while not stop.is_set() and time.monotonic() < deadline:
        ok = kernel.ReadFile(handle, buffer, MAX_MESSAGE, c.byref(read), None)
        error = 0 if ok else c.get_last_error()
        if not ok and error in (232, 536):  # no request yet
            stop.wait(0.05)
            continue
        if not ok and error in (109, 233):  # client closed
            return
        if not ok and error != 234:  # ERROR_MORE_DATA means oversized message
            raise OSError(error, "pipe read failed")
        request = buffer.raw[:read.value] if ok else b""
        privileged = authorize_advapi is None or _privileged_pipe_client(handle, kernel, authorize_advapi)
        if home_ras_handler is not None:
            # Its pipe is SYSTEM/admin-only, independently named and never
            # combined with the normal application protocol.
            try:
                if authorize_advapi is not None or not privileged:
                    raise PermissionError('invalid HOME authorization mode')
                response = home_ras_handler.handle(request)
                if type(response) is not bytes or not response or len(response) > MAX_MESSAGE:
                    raise ValueError('invalid HOME response')
            except BaseException:
                response = b'{"ok":false,"error":"operation_unavailable"}'
            finally:
                c.memset(buffer, 0, c.sizeof(buffer))
        elif privileged:
            response = response_for(request, snapshot_provider, preferences, application)
        else:
            response = response_for_unprivileged(request, snapshot_provider)
        written = w.DWORD()
        out = c.create_string_buffer(response)
        if not kernel.WriteFile(handle, out, len(response), c.byref(written), None):
            if c.get_last_error() in (109, 232, 233):
                return
            raise OSError(c.get_last_error(), "pipe write failed")
        # Give the client time to consume the message before DisconnectNamedPipe;
        # do not use FlushFileBuffers (it can wait forever on an unresponsive client).
        until = time.monotonic() + 1.0
        while not stop.is_set() and time.monotonic() < until:
            if not kernel.ReadFile(handle, buffer, MAX_MESSAGE, c.byref(read), None):
                if c.get_last_error() in (109, 233):
                    break
            stop.wait(0.02)
        return



def _privileged_pipe_client(pipe, kernel, advapi) -> bool:
    """Check the actual sender token, reverting before any request dispatch.

    On all API errors treat the caller as unprivileged. Failure to revert is
    fatal: never run service operations under an impersonated client token.
    """
    advapi.ImpersonateNamedPipeClient.argtypes = [w.HANDLE]
    advapi.ImpersonateNamedPipeClient.restype = w.BOOL
    advapi.RevertToSelf.argtypes = []
    advapi.RevertToSelf.restype = w.BOOL
    advapi.OpenThreadToken.argtypes = [w.HANDLE, w.DWORD, w.BOOL, c.POINTER(w.HANDLE)]
    advapi.OpenThreadToken.restype = w.BOOL
    advapi.CheckTokenMembership.argtypes = [w.HANDLE, c.c_void_p, c.POINTER(w.BOOL)]
    advapi.CheckTokenMembership.restype = w.BOOL
    kernel.GetCurrentThread.argtypes = []
    kernel.GetCurrentThread.restype = w.HANDLE
    if not advapi.ImpersonateNamedPipeClient(pipe):
        return False
    token = w.HANDLE()
    admins, system = c.c_void_p(), c.c_void_p()
    try:
        if not advapi.OpenThreadToken(kernel.GetCurrentThread(), 0x8, True, c.byref(token)):
            return False
        if not advapi.ConvertStringSidToSidW('S-1-5-32-544', c.byref(admins)):
            return False
        if not advapi.ConvertStringSidToSidW('S-1-5-18', c.byref(system)):
            return False
        member = w.BOOL()
        if not advapi.CheckTokenMembership(token, admins, c.byref(member)):
            return False
        if member.value:
            return True
        # SYSTEM is a privileged user even if it is not an Administrators SID.
        size = w.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, c.byref(size))
        if not size.value or size.value > 65536:
            return False
        buf = c.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, 1, buf, size.value, c.byref(size)):
            return False
        return bool(advapi.EqualSid(c.cast(buf, c.POINTER(TokenUser)).contents.user.sid, system))
    finally:
        if token:
            kernel.CloseHandle(token)
        if admins:
            kernel.LocalFree(admins)
        if system:
            kernel.LocalFree(system)
        if not advapi.RevertToSelf():
            raise OSError(c.get_last_error(), 'cannot end pipe client impersonation')


class ServiceStatusProcess(c.Structure):
    _fields_ = [(name, w.DWORD) for name in (
        "service_type", "state", "controls", "exit_code", "service_exit_code",
        "checkpoint", "wait_hint", "pid", "flags")]


class SidAndAttributes(c.Structure):
    _fields_ = [("sid", c.c_void_p), ("attributes", w.DWORD)]


class TokenUser(c.Structure):
    _fields_ = [("user", SidAndAttributes)]


def _verify_server(handle, kernel, advapi, *, _home_ras_test_id=None) -> None:
    """Fail closed before sending any request to an unverified pipe server."""
    _pipe_name, service_name = _pipe_identity(_home_ras_test_id)
    pid = w.DWORD()
    if not kernel.GetNamedPipeServerProcessId(handle, c.byref(pid)) or not pid.value:
        raise OSError(c.get_last_error(), "cannot identify service pipe server")
    manager = advapi.OpenSCManagerW(None, None, 0x1)  # SC_MANAGER_CONNECT
    if not manager:
        raise OSError(c.get_last_error(), "cannot query service manager")
    try:
        service = advapi.OpenServiceW(manager, service_name, 0x4)  # SERVICE_QUERY_STATUS
        if not service:
            raise OSError(c.get_last_error(), "cannot query service")
        try:
            info = ServiceStatusProcess()
            needed = w.DWORD()
            if not advapi.QueryServiceStatusEx(service, 0, c.byref(info), c.sizeof(info), c.byref(needed)):
                raise OSError(c.get_last_error(), "cannot query service process")
            if info.state != 4 or info.pid != pid.value:
                raise PermissionError("named pipe is not owned by the running CSL-VPN service")
        finally:
            advapi.CloseServiceHandle(service)
    finally:
        advapi.CloseServiceHandle(manager)

    _verify_pipe_owner(handle, kernel, advapi)


def _verify_pipe_owner(handle, kernel, advapi) -> None:
    """Verify the immutable SYSTEM ownership of this connected pipe object.

    An ordinary user cannot query a SYSTEM process token. Reading this pipe's
    owner works with READ_CONTROL and also prevents PID-reuse handle spoofing.
    Non-admin users cannot create a pipe with SYSTEM as its owner. An elevated
    administrator is outside this boundary and can reconfigure the service.
    """
    advapi.GetSecurityInfo.argtypes = [w.HANDLE, w.DWORD, w.DWORD, c.POINTER(c.c_void_p),
                                      c.c_void_p, c.c_void_p, c.c_void_p, c.POINTER(c.c_void_p)]
    advapi.GetSecurityInfo.restype = w.DWORD
    owner, descriptor, system_sid = c.c_void_p(), c.c_void_p(), c.c_void_p()
    try:
        error = advapi.GetSecurityInfo(handle, 6, 1, c.byref(owner), None, None, None,
                                       c.byref(descriptor))  # SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION
        if error:
            raise OSError(error, 'cannot query service pipe owner')
        if not owner:
            raise PermissionError('service pipe has no owner')
        if not advapi.ConvertStringSidToSidW('S-1-5-18', c.byref(system_sid)):
            raise OSError(c.get_last_error(), 'cannot resolve SYSTEM SID')
        if not advapi.EqualSid(owner, system_sid):
            raise PermissionError('service pipe is not owned by LocalSystem')
    finally:
        if system_sid:
            kernel.LocalFree(system_sid)
        if descriptor:
            kernel.LocalFree(descriptor)


def _query(method: str, timeout: float = 3.0, changes=None, *, slug=None, enabled=None,
           job_id=None, server=None, protocol=None, enrollment=None, _home_ras_test_id=None,
           _home_request=None) -> dict:
    """Query an authenticated local service. Call outside the GUI thread.

    A private test identity only permits the status request unless an explicit,
    independently validated HOME control frame is supplied.
    """
    if _home_ras_test_id is not None and (method != 'status' or changes is not None
            or any(value is not None for value in (slug, enabled, job_id, server, protocol, enrollment))):
        raise ValueError('invalid HOME test request')
    if _home_request is not None:
        if (_home_ras_test_id is None or method != 'status' or changes is not None
                or any(value is not None for value in (slug, enabled, job_id, server, protocol, enrollment))):
            raise ValueError('invalid HOME test request')
        from .service_home_ras_protocol import parse_request
        parse_request(_home_request)  # Reject malformed/oversized data before opening a pipe.
    pipe_name, _service_name = _pipe_identity(_home_ras_test_id)
    kernel, advapi = _win()
    deadline = time.monotonic() + max(0.1, min(timeout, 10.0))
    invalid = c.c_void_p(-1).value
    while True:
        # Only identity-level impersonation is needed by the service. A fake
        # pipe cannot borrow the client's privileges before verification.
        handle = kernel.CreateFileW(pipe_name, PIPE_CLIENT_ACCESS, 0, None, 3,
                                    0x00100000 | 0x00010000, None)  # SQOS | IDENTIFICATION
        if handle != invalid:
            break
        error = c.get_last_error()
        if error != 231 or time.monotonic() >= deadline:  # ERROR_PIPE_BUSY
            raise OSError(error, "service unavailable or access denied")
        kernel.WaitNamedPipeW(pipe_name, max(1, min(100, int((deadline - time.monotonic()) * 1000))))
    source = None
    try:
        _verify_server(handle, kernel, advapi, _home_ras_test_id=_home_ras_test_id)
        mode = w.DWORD(0x2 | 0x1)  # PIPE_READMODE_MESSAGE | PIPE_NOWAIT
        if not kernel.SetNamedPipeHandleState(handle, c.byref(mode), None, None):
            raise OSError(c.get_last_error(), "cannot configure service pipe")
        request_data = {"version": PROTOCOL_VERSION, "method": method}
        if changes is not None:
            request_data["changes"] = changes
        if slug is not None:
            request_data["slug"] = slug
            if method in {"set_network_auto_connect", "set_tunnel_desired"}:
                request_data["enabled"] = enabled
        if job_id is not None:
            request_data["job_id"] = job_id
        if server is not None:
            request_data["server"] = server
        if protocol is not None:
            request_data["protocol"] = protocol
        if enrollment is not None:
            request_data["enrollment"] = enrollment
        request = (_home_request if _home_request is not None else
                   json.dumps(request_data, separators=(",", ":")).encode("utf-8"))
        if len(request) > MAX_MESSAGE:
            raise ValueError("service request too large")
        sent = w.DWORD()
        source = c.create_string_buffer(request)
        if not kernel.WriteFile(handle, source, len(request), c.byref(sent), None) or sent.value != len(request):
            raise OSError(c.get_last_error(), "service request failed")
        out = c.create_string_buffer(MAX_MESSAGE)
        result_size = w.DWORD()
        while time.monotonic() < deadline:
            if kernel.ReadFile(handle, out, MAX_MESSAGE, c.byref(result_size), None):
                result = json.loads(out.raw[:result_size.value].decode("utf-8"))
                if not isinstance(result, dict) or result.get("ok") is not True:
                    raise ValueError("unexpected service response")
                return result
            error = c.get_last_error()
            if error != 232:  # ERROR_NO_DATA
                raise OSError(error, "service response failed")
            time.sleep(0.02)
        raise TimeoutError("service response timed out")
    finally:
        if source is not None:
            c.memset(source, 0, c.sizeof(source))
        kernel.CloseHandle(handle)


def query_home_ras_control(test_id: str, raw: bytes, timeout: float = 3.0) -> dict:
    """Send a validated HOME frame only after verifying its service PID/owner.

    No callers are wired to this private test protocol. The byte string and
    Python JSON values may remain in memory despite wiping the native buffer.
    """
    from .service_home_ras_protocol import parse_request
    from .service_home_ras_control import _state
    method, _request = parse_request(raw)
    result = _query('status', timeout, _home_ras_test_id=test_id, _home_request=raw)
    if (type(result) is not dict or result.get('ok') is not True
            or type(result.get('version')) is not int or result['version'] != PROTOCOL_VERSION):
        raise ValueError('invalid HOME service response')
    if method == 'status':
        if set(result) != {'ok', 'version', 'state', 'outcome', 'traffic'}:
            raise ValueError('invalid HOME service response')
        sanitized = _state(result)
        if any(result[key] != value for key, value in sanitized.items()):
            raise ValueError('invalid HOME service response')
        return {'ok': True, 'version': PROTOCOL_VERSION, **sanitized}
    if set(result) != {'ok', 'version', 'accepted'} or result['accepted'] is not True:
        raise ValueError('invalid HOME service response')
    return {'ok': True, 'version': PROTOCOL_VERSION, 'accepted': True}


def query_status(timeout: float = 3.0) -> dict:
    return _query("status", timeout)


def query_application_snapshot(timeout: float = 3.0) -> dict:
    result = _query("app_snapshot", timeout)
    if result.get("version") != PROTOCOL_VERSION or not isinstance(result.get("app"), dict):
        raise ValueError("invalid service snapshot")
    return result["app"]


def get_service_preferences(timeout: float = 3.0) -> dict:
    result = _query("get_preferences", timeout)
    from .service_preferences import validate
    return validate(result.get("preferences"))


def set_service_preferences(changes: dict, timeout: float = 3.0) -> dict:
    from .service_preferences import validate
    checked = validate(changes, partial=True)
    result = _query("set_preferences", timeout, changes=checked)
    return validate(result.get("preferences"))


def get_service_app_settings(timeout: float = 3.0) -> dict:
    from .service_runtime import validate_app_settings, APP_SETTINGS
    result = _query("get_app_settings", timeout)
    settings = validate_app_settings(result.get("settings"))
    if set(settings) != APP_SETTINGS:
        raise ValueError("incomplete service settings")
    return settings


def set_service_app_settings(changes: dict, timeout: float = 3.0) -> dict:
    from .service_runtime import validate_app_settings, APP_SETTINGS
    checked = validate_app_settings(changes)
    result = _query("set_app_settings", timeout, changes=checked)
    settings = validate_app_settings(result.get("settings"))
    if set(settings) != APP_SETTINGS:
        raise ValueError("incomplete service settings")
    return settings


def set_service_tunnel_desired(slug: str, enabled: bool, timeout: float = 3.0) -> dict:
    from .service_runtime import valid_network_id
    if not valid_network_id(slug) or type(enabled) is not bool:
        raise ValueError('invalid tunnel request')
    tunnel = _query('set_tunnel_desired', timeout, slug=slug, enabled=enabled).get('tunnel')
    if (type(tunnel) is not dict or set(tunnel) != {'state', 'desired'}
            or tunnel['state'] not in {'idle', 'connecting', 'connected', 'disconnecting', 'cleanup', 'retrying', 'blocked', 'error'}
            or type(tunnel['desired']) is not bool):
        raise ValueError('invalid tunnel response')
    return tunnel


def set_service_network_auto_connect(slug: str, enabled: bool, timeout: float = 3.0) -> bool:
    from .service_runtime import valid_network_id
    if not valid_network_id(slug) or type(enabled) is not bool:
        raise ValueError("invalid network setting")
    result = _query("set_network_auto_connect", timeout, slug=slug, enabled=enabled)
    network = result.get("network")
    if (not isinstance(network, dict) or set(network) != {"auto_connect"}
            or type(network["auto_connect"]) is not bool):
        raise ValueError("invalid service network setting")
    return network["auto_connect"]


def start_service_discovery(timeout: float = 3.0) -> str:
    result = _query("start_discovery", timeout)
    job_id = result.get("job_id")
    if (type(job_id) is not str or len(job_id) != 32
            or any(ch not in '0123456789abcdef' for ch in job_id)):
        raise ValueError("invalid service job identifier")
    return job_id


def service_discovery_status(job_id: str, timeout: float = 3.0) -> dict:
    if (type(job_id) is not str or len(job_id) != 32
            or any(ch not in '0123456789abcdef' for ch in job_id)):
        raise ValueError("invalid service job identifier")
    result = _query("discovery_status", timeout, job_id=job_id)
    job = result.get("job")
    if not isinstance(job, dict) or job.get("state") not in {"running", "complete", "error"}:
        raise ValueError("invalid service job status")
    return job


def get_service_server(timeout: float = 3.0) -> str:
    from .service_runtime import validate_server_url
    return validate_server_url(_query("get_server", timeout).get("server"))


def set_service_server(server: str, timeout: float = 3.0) -> str:
    from .service_runtime import validate_server_url
    checked = validate_server_url(server)
    return validate_server_url(_query("set_server", timeout, server=checked).get("server"))


def remove_service_inactive_network(slug: str, timeout: float = 3.0) -> None:
    from .service_runtime import valid_network_id
    if not valid_network_id(slug):
        raise ValueError('invalid network identifier')
    if _query('remove_inactive_network', timeout, slug=slug).get('removed') is not True:
        raise ValueError('invalid service network response')


def set_service_network_office(slug: str, changes: dict, timeout: float = 3.0) -> dict:
    from .service_runtime import valid_network_id, validate_office_changes
    if not valid_network_id(slug):
        raise ValueError("invalid network identifier")
    checked = validate_office_changes(changes)
    result = _query("set_network_office", timeout, changes=checked, slug=slug)
    office = result.get("office")
    if (not isinstance(office, dict) or set(office) != {"office_mode", "office_host"}
            or type(office['office_mode']) is not bool or type(office['office_host']) is not str):
        raise ValueError("invalid office settings")
    if office['office_host']:
        validate_office_changes({'office_host': office['office_host']})
    return office


def set_service_network_protocol(slug: str, protocol: str, timeout: float = 3.0) -> str:
    from .service_runtime import valid_network_id
    from .settings import PROTOCOLS
    if not valid_network_id(slug) or type(protocol) is not str or protocol not in {p[0] for p in PROTOCOLS}:
        raise ValueError("invalid network protocol")
    value = _query("set_network_protocol", timeout, slug=slug, protocol=protocol).get("protocol")
    if value != protocol:
        raise ValueError("invalid service network protocol")
    return value


def start_service_enrollment(slug, protocol, token='', email='', password='', timeout=3.0):
    from .service_enrollment import validate_enrollment_request
    validate_enrollment_request(slug, protocol, token, email, password)
    args = {'slug': slug, 'protocol': protocol, 'token': token, 'email': email, 'password': password}
    result = _query('start_enrollment', timeout, enrollment=args)
    job_id = result.get('job_id')
    if type(job_id) is not str or len(job_id) != 32 or any(ch not in '0123456789abcdef' for ch in job_id):
        raise ValueError('invalid enrollment job identifier')
    return job_id


def service_enrollment_status(job_id, timeout=3.0):
    if type(job_id) is not str or len(job_id) != 32 or any(ch not in '0123456789abcdef' for ch in job_id):
        raise ValueError('invalid enrollment job identifier')
    job = _query('enrollment_status', timeout, job_id=job_id).get('job')
    if type(job) is not dict or job.get('state') not in {'running', 'complete', 'error'}:
        raise ValueError('invalid enrollment job status')
    if job['state'] == 'complete' and job.get('result') not in ({'outcome': 'complete'}, {'outcome': 'recovery_required'}):
        raise ValueError('invalid enrollment job result')
    return job


def service_enrollment_recovery(timeout=3.0):
    recovery = _query('enrollment_recovery', timeout).get('recovery')
    if type(recovery) is not dict or recovery.get('state') not in {'clear', 'saved', 'recovery_required'}:
        raise ValueError('invalid enrollment recovery status')
    return recovery


def acknowledge_service_saved_enrollment(timeout=3.0):
    recovery = _query('acknowledge_saved_enrollment', timeout).get('recovery')
    if recovery != {'state': 'clear'}:
        raise ValueError('invalid enrollment recovery result')
    return recovery
