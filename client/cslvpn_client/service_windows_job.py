"""Experimental Windows job-contained process primitive, not a tunnel driver.

No user-supplied binary or arguments may be passed by a service caller. The
caller must separately verify image/parent directory integrity, protect all
configuration and credentials, and durably journal ambiguous creation before
using this primitive. No production service currently imports it.

Windows documents no completion barrier for all descendants or an interrupted
CreateProcessW. A successful shutdown proves only the original process handle
was signaled and that job accounting reported zero at a point in time. It is
NOT sufficient by itself to release a crash-recovery ownership journal.
"""
from __future__ import annotations

import ctypes as c
from ctypes import wintypes as w
import ntpath
import subprocess
import threading
import time


class _BasicLimit(c.Structure):
    _fields_ = [('PerProcessUserTimeLimit', c.c_longlong), ('PerJobUserTimeLimit', c.c_longlong),
                ('LimitFlags', w.DWORD), ('MinimumWorkingSetSize', c.c_size_t),
                ('MaximumWorkingSetSize', c.c_size_t), ('ActiveProcessLimit', w.DWORD),
                ('Affinity', c.c_size_t), ('PriorityClass', w.DWORD), ('SchedulingClass', w.DWORD)]


class _IoCounters(c.Structure):
    _fields_ = [(x, c.c_ulonglong) for x in ('ReadOperationCount', 'WriteOperationCount',
        'OtherOperationCount', 'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]


class _ExtendedLimit(c.Structure):
    _fields_ = [('BasicLimitInformation', _BasicLimit), ('IoInfo', _IoCounters),
                ('ProcessMemoryLimit', c.c_size_t), ('JobMemoryLimit', c.c_size_t),
                ('PeakProcessMemoryUsed', c.c_size_t), ('PeakJobMemoryUsed', c.c_size_t)]


class _Accounting(c.Structure):
    _fields_ = [(x, c.c_longlong) for x in ('TotalUserTime', 'TotalKernelTime',
        'ThisPeriodTotalUserTime', 'ThisPeriodTotalKernelTime')] + [
        (x, w.DWORD) for x in ('TotalPageFaultCount', 'TotalProcesses', 'ActiveProcesses', 'TotalTerminatedProcesses')]


class _StartupInfo(c.Structure):
    _fields_ = [('cb', w.DWORD), ('lpReserved', w.LPWSTR), ('lpDesktop', w.LPWSTR),
        ('lpTitle', w.LPWSTR), ('dwX', w.DWORD), ('dwY', w.DWORD), ('dwXSize', w.DWORD),
        ('dwYSize', w.DWORD), ('dwXCountChars', w.DWORD), ('dwYCountChars', w.DWORD),
        ('dwFillAttribute', w.DWORD), ('dwFlags', w.DWORD), ('wShowWindow', w.WORD),
        ('cbReserved2', w.WORD), ('lpReserved2', c.POINTER(c.c_byte)),
        ('hStdInput', w.HANDLE), ('hStdOutput', w.HANDLE), ('hStdError', w.HANDLE)]


class _StartupInfoEx(c.Structure):
    _fields_ = [('StartupInfo', _StartupInfo), ('lpAttributeList', c.c_void_p)]


class _ProcessInfo(c.Structure):
    _fields_ = [('hProcess', w.HANDLE), ('hThread', w.HANDLE), ('dwProcessId', w.DWORD), ('dwThreadId', w.DWORD)]


def _api():
    if not hasattr(c, 'WinDLL'): raise RuntimeError('Windows job process requires Windows')
    k = c.WinDLL('kernel32', use_last_error=True)
    signatures = {
        'CreateJobObjectW': ([c.c_void_p, w.LPCWSTR], w.HANDLE),
        'SetInformationJobObject': ([w.HANDLE, w.DWORD, c.c_void_p, w.DWORD], w.BOOL),
        'QueryInformationJobObject': ([w.HANDLE, w.DWORD, c.c_void_p, w.DWORD, c.c_void_p], w.BOOL),
        'TerminateJobObject': ([w.HANDLE, w.UINT], w.BOOL),
        'InitializeProcThreadAttributeList': ([c.c_void_p, w.DWORD, w.DWORD, c.POINTER(c.c_size_t)], w.BOOL),
        'UpdateProcThreadAttribute': ([c.c_void_p, w.DWORD, c.c_size_t, c.c_void_p, c.c_size_t,
                                       c.c_void_p, c.c_void_p], w.BOOL),
        'DeleteProcThreadAttributeList': ([c.c_void_p], None),
        'CreateProcessW': ([w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p, w.BOOL, w.DWORD, c.c_void_p,
                            w.LPCWSTR, c.POINTER(_StartupInfo), c.POINTER(_ProcessInfo)], w.BOOL),
        'IsProcessInJob': ([w.HANDLE, w.HANDLE, c.POINTER(w.BOOL)], w.BOOL),
        'ResumeThread': ([w.HANDLE], w.DWORD),
        'TerminateProcess': ([w.HANDLE, w.UINT], w.BOOL),
        'WaitForSingleObject': ([w.HANDLE, w.DWORD], w.DWORD),
        'CloseHandle': ([w.HANDLE], w.BOOL),
    }
    for name, (args, result) in signatures.items():
        function = getattr(k, name); function.argtypes = args; function.restype = result
    return k


def _inputs(exe, args, cwd):
    # Syntax validation is NOT a proof of executable identity or secure storage.
    for path in (exe, cwd):
        if (type(path) is not str or not ntpath.isabs(path) or not ntpath.splitdrive(path)[0]
                or '\x00' in path or len(path) > 32000):
            raise ValueError('invalid process path')
    if (type(args) is not list or len(args) > 64 or any(type(x) is not str or '\x00' in x
            or len(x) > 32000 for x in args)):
        raise ValueError('invalid process arguments')
    command = subprocess.list2cmdline([exe, *args])
    if len(command) >= 32767: raise ValueError('process command too long')
    return command


class ProcessLaunchError(RuntimeError):
    """A process may exist; the handle must be retained for explicit cleanup."""
    def __init__(self, process):
        super().__init__('job process startup requires cleanup')
        self.process = process


class WindowsJobProcess:
    def __init__(self, kernel, job, process, pid):
        self._k, self._job, self._process = kernel, job, process
        self.pid = pid
        self._lock = threading.Lock()
        self._closed = False
        self._member = False

    @classmethod
    def start(cls, exe, args, *, cwd):
        command = _inputs(exe, args, cwd)
        k = _api()
        job = k.CreateJobObjectW(None, None)  # unnamed, non-inheritable
        if not job: raise OSError(c.get_last_error(), 'cannot create job')
        attributes = None
        initialized = False
        pi = _ProcessInfo()
        owned = None
        try:
            limits = _ExtendedLimit()
            limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE; no breakaway flags
            if not k.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)):
                raise OSError(c.get_last_error(), 'cannot configure job')
            size = c.c_size_t()
            k.InitializeProcThreadAttributeList(None, 1, 0, c.byref(size))
            if not 0 < size.value <= 65536: raise OSError('invalid process attribute list size')
            attributes = c.create_string_buffer(size.value)
            if not k.InitializeProcThreadAttributeList(attributes, 1, 0, c.byref(size)):
                raise OSError(c.get_last_error(), 'cannot initialize process attributes')
            initialized = True
            # The array must remain alive through DeleteProcThreadAttributeList.
            jobs = (w.HANDLE * 1)(job)
            if not k.UpdateProcThreadAttribute(attributes, 0, 0x0002000D, c.byref(jobs), c.sizeof(jobs), None, None):
                raise OSError(c.get_last_error(), 'cannot configure process job')
            startup = _StartupInfoEx()
            startup.StartupInfo.cb = c.sizeof(startup)
            startup.lpAttributeList = c.cast(attributes, c.c_void_p)
            # No inherited handles, suspended until job membership is checked.
            cmd = c.create_unicode_buffer(command)
            if not k.CreateProcessW(exe, cmd, None, None, False, 0x00080000 | 0x4 | 0x08000000,
                                    None, cwd, c.byref(startup.StartupInfo), c.byref(pi)):
                raise OSError(c.get_last_error(), 'cannot create contained process')
            owned = cls(k, job, pi.hProcess, pi.dwProcessId)
            member = w.BOOL()
            if not k.IsProcessInJob(pi.hProcess, job, c.byref(member)) or not member.value:
                # May be suspended outside the job: retain process and job handles.
                raise ProcessLaunchError(owned)
            owned._member = True
            if k.ResumeThread(pi.hThread) == 0xFFFFFFFF:
                raise ProcessLaunchError(owned)
            return owned
        except ProcessLaunchError:
            raise
        except BaseException:
            # Once a process handle was returned, never lose the only cleanup
            # handle even if Python/ctypes fails between create and return.
            if owned is not None:
                raise ProcessLaunchError(owned) from None
            raise
        finally:
            if pi.hThread: k.CloseHandle(pi.hThread)
            if initialized: k.DeleteProcThreadAttributeList(attributes)
            if owned is None: k.CloseHandle(job)

    def running(self):
        with self._lock:
            if self._closed or not self._process: return False
            result = self._k.WaitForSingleObject(self._process, 0)
            if result == 0: return False
            if result == 258: return True
            raise OSError(c.get_last_error(), 'cannot query process')

    def shutdown(self, timeout=15.0):
        """Terminate job, wait for initial process and observe zero accounting.

        False/exception retains handles for retry. Even True is not a complete
        proof of descendant cleanup or safe crash recovery; see module docstring.
        """
        if type(timeout) not in (int, float) or not 0 <= timeout <= 120:
            raise ValueError('invalid shutdown timeout')
        with self._lock:
            if self._closed: return True
            deadline = time.monotonic() + timeout
            if not self._k.TerminateJobObject(self._job, 1):
                raise OSError(c.get_last_error(), 'cannot terminate job')
            if self._process:
                result = self._k.WaitForSingleObject(self._process, 0)
                if result == 258:
                    # TerminateJobObject is asynchronous; a second TerminateProcess
                    # on an already-dying member can return ACCESS_DENIED. Wait on
                    # the handle instead. If membership was not verified, attempt
                    # direct termination; an error is not proof of completion.
                    if not self._member:
                        self._k.TerminateProcess(self._process, 1)
                    remaining = max(0, min(120000, int((deadline - time.monotonic()) * 1000)))
                    result = self._k.WaitForSingleObject(self._process, remaining)
                if result == 258: return False
                if result != 0: raise OSError(c.get_last_error(), 'cannot wait for process')
                if not self._k.CloseHandle(self._process): raise OSError(c.get_last_error(), 'cannot close process handle')
                self._process = None
            while True:
                info = _Accounting()
                if not self._k.QueryInformationJobObject(self._job, 1, c.byref(info), c.sizeof(info), None):
                    raise OSError(c.get_last_error(), 'cannot query job accounting')
                if info.ActiveProcesses == 0: break
                if time.monotonic() >= deadline: return False
                time.sleep(min(.05, max(0, deadline - time.monotonic())))
            if not self._k.CloseHandle(self._job): raise OSError(c.get_last_error(), 'cannot close job handle')
            self._job = None
            self._closed = True
            return True
