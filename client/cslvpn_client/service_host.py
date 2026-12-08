"""Windows SCM service host. Does not manage tunnels until service integration.

The small platform-independent worker contract keeps SCM callbacks responsive:
``run(stop_event, ready)`` must call ready() only after successful initialization
and must return after the event is set. The executable remains
an internal development artifact until the UI, protected IPC and core are
integrated. Never register this host as the production client service yet.
"""
from __future__ import annotations

import logging
import threading

SERVICE_NAME = "CslVpnClient"


def idle_worker(stop_event: threading.Event, ready) -> None:
    """Lifecycle-only worker for validating SCM integration in CI."""
    ready()
    stop_event.wait()


def _service_identity(home_ras_test_id=None):
    """Derive the private HOME test identity, never an arbitrary service name."""
    if home_ras_test_id is None:
        return SERVICE_NAME
    from .service_home_ras_plan import make_plan
    return make_plan(home_ras_test_id).service_name


def dispatch(worker=idle_worker, *, _home_ras_test_id=None) -> int:
    """Run under SCM. HOME identity support alone does not install or enable a test."""
    service_name = _service_identity(_home_ras_test_id)
    import ctypes as c
    from ctypes import wintypes as w

    if not hasattr(c, "WinDLL"):
        raise RuntimeError("Windows service host is only available on Windows")
    advapi = c.WinDLL("advapi32", use_last_error=True)
    U32 = c.c_uint32
    HANDLE = c.c_void_p
    WINFUNCTYPE = c.WINFUNCTYPE
    MAIN = WINFUNCTYPE(None, U32, c.POINTER(w.LPWSTR))
    HANDLER = WINFUNCTYPE(U32, U32, U32, c.c_void_p, c.c_void_p)

    class ServiceStatus(c.Structure):
        _fields_ = [("service_type", U32), ("current_state", U32),
                    ("controls_accepted", U32), ("win32_exit_code", U32),
                    ("service_specific_exit_code", U32), ("checkpoint", U32),
                    ("wait_hint", U32)]

    class ServiceTableEntry(c.Structure):
        _fields_ = [("name", w.LPWSTR), ("main", MAIN)]

    register = advapi.RegisterServiceCtrlHandlerExW
    register.argtypes = [w.LPCWSTR, HANDLER, c.c_void_p]
    register.restype = HANDLE
    report = advapi.SetServiceStatus
    report.argtypes = [HANDLE, c.POINTER(ServiceStatus)]
    report.restype = w.BOOL
    dispatcher = advapi.StartServiceCtrlDispatcherW
    dispatcher.argtypes = [c.POINTER(ServiceTableEntry)]
    dispatcher.restype = w.BOOL

    stop = threading.Event()
    handle = None
    status_lock = threading.Lock()
    state = 0

    def set_status(new_state: int, exit_code: int = 0) -> None:
        nonlocal state
        with status_lock:
            # A STOP received during startup must not be overwritten by RUNNING.
            if stop.is_set() and new_state == 4:
                return
            state = new_state
            accepted = 0x1 | 0x4 if new_state == 4 else 0  # STOP | SHUTDOWN
            status = ServiceStatus(0x10, new_state, accepted, exit_code, 0,
                                   1 if new_state in (2, 3) else 0,
                                   30000 if new_state in (2, 3) else 0)
            if handle and not report(handle, c.byref(status)):
                logging.error("SetServiceStatus failed: %s", c.get_last_error())

    @HANDLER
    def control(code, _event_type, _event_data, _context):
        if code in (1, 5):  # STOP / SHUTDOWN
            stop.set()
            set_status(3)  # STOP_PENDING
        elif code == 4:  # INTERROGATE
            set_status(state)
        return 0

    @MAIN
    def main(_argc, _argv):
        nonlocal handle
        handle = register(service_name, control, None)
        if not handle:
            logging.error("RegisterServiceCtrlHandlerExW failed: %s", c.get_last_error())
            return
        set_status(2)  # START_PENDING
        code = 0
        try:
            if not stop.is_set():
                # The worker signals readiness only after all startup resources
                # exist. An initialization failure must not report RUNNING.
                worker(stop, lambda: set_status(4))
        except Exception:
            logging.exception("Service worker failed")
            code = 1064  # ERROR_EXCEPTION_IN_SERVICE
        finally:
            set_status(1, code)  # STOPPED

    table = (ServiceTableEntry * 2)()
    table[0] = ServiceTableEntry(service_name, main)
    table[1] = ServiceTableEntry(None, MAIN())
    if not dispatcher(table):
        error = c.get_last_error()
        logging.error("StartServiceCtrlDispatcherW failed: %s", error)
        return error or 1
    return 0
