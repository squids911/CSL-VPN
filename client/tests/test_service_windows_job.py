"""Portable validation tests; real kernel behavior is tested separately in CI."""
import pytest
from cslvpn_client.service_windows_job import _inputs


def test_valid_windows_arguments_are_quoted_not_interpreted_by_a_shell():
    result = _inputs(r'C:\Program Files\OpenVPN\bin\openvpn.exe', ['--config', r'C:\private dir\one.ovpn'], r'C:\private dir')
    assert result == r'"C:\Program Files\OpenVPN\bin\openvpn.exe" --config "C:\private dir\one.ovpn"'


@pytest.mark.parametrize('exe,args,cwd', [
    ('openvpn.exe', [], r'C:\safe'),
    (r'C:\safe\openvpn.exe', [], 'relative'),
    ('C:\\safe\\openvpn.exe\0bad', [], r'C:\safe'),
    (r'C:\safe\openvpn.exe', ['one\0two'], r'C:\safe'),
    (r'C:\safe\openvpn.exe', ['x'] * 65, r'C:\safe'),
    (r'C:\safe\openvpn.exe', ['x' * 32760], r'C:\safe'),
    (r'C:\safe\openvpn.exe', ('tuple',), r'C:\safe'),
])
def test_invalid_process_invocations_rejected(exe, args, cwd):
    with pytest.raises(ValueError): _inputs(exe, args, cwd)


def test_job_member_waits_after_asynchronous_termination_without_double_terminate():
    from cslvpn_client.service_windows_job import WindowsJobProcess, _Accounting
    import ctypes
    class FakeKernel:
        def __init__(self): self.waits = [258, 0]; self.direct = 0; self.closed = []
        def TerminateJobObject(self, job, code): return 1
        def WaitForSingleObject(self, handle, milliseconds): return self.waits.pop(0)
        def TerminateProcess(self, handle, code): self.direct += 1; return 0
        def CloseHandle(self, handle): self.closed.append(handle); return 1
        def QueryInformationJobObject(self, job, kind, out, size, returned):
            ctypes.cast(out, ctypes.POINTER(_Accounting)).contents.ActiveProcesses = 0
            return 1
    kernel = FakeKernel()
    process = WindowsJobProcess(kernel, 100, 200, 42)
    process._member = True
    assert process.shutdown(1) is True
    assert kernel.direct == 0 and kernel.closed == [200, 100]


def test_timeout_retains_handles_when_process_completion_is_unknown():
    from cslvpn_client.service_windows_job import WindowsJobProcess
    class FakeKernel:
        def TerminateJobObject(self, job, code): return 1
        def WaitForSingleObject(self, handle, milliseconds): return 258
        def TerminateProcess(self, handle, code): return 0
        def CloseHandle(self, handle): raise AssertionError('must retain handles')
    process = WindowsJobProcess(FakeKernel(), 100, 200, 42)
    assert process.shutdown(0) is False
    assert process._process == 200 and process._job == 100


def test_exception_after_create_keeps_ownership_handle(monkeypatch):
    import ctypes
    from cslvpn_client import service_windows_job as job
    class Kernel:
        def CreateJobObjectW(self, *args): return 100
        def SetInformationJobObject(self, *args): return 1
        def InitializeProcThreadAttributeList(self, ptr, count, flags, length):
            ctypes.cast(length, ctypes.POINTER(ctypes.c_size_t)).contents.value = 64
            return bool(ptr)
        def UpdateProcThreadAttribute(self, *args): return 1
        def CreateProcessW(self, exe, cmd, sa, ta, inherit, flags, env, cwd, startup, out):
            info = ctypes.cast(out, ctypes.POINTER(job._ProcessInfo)).contents
            info.hProcess, info.hThread, info.dwProcessId = 200, 300, 42
            return 1
        def IsProcessInJob(self, *args): raise RuntimeError('injected error')
        def CloseHandle(self, handle): self.closed.append(handle); return 1
        def DeleteProcThreadAttributeList(self, attrs): pass
        def __init__(self): self.closed = []
    kernel = Kernel()
    monkeypatch.setattr(job, '_api', lambda: kernel)
    with pytest.raises(job.ProcessLaunchError) as exc:
        job.WindowsJobProcess.start(r'C:\safe\app.exe', [], cwd=r'C:\safe')
    assert exc.value.process._process == 200 and exc.value.process._job == 100
    assert kernel.closed == [300]  # thread only; cleanup handles remain retained
