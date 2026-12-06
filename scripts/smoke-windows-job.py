"""Disposable Windows CI VM only: creation-time job, child and owner loss.

Uses Python processes and a temporary directory, never a real VPN. Observes
specific process handles; does not prove unattended process-creation races,
third-party brokers, network cleanup or safe journal recovery.
"""
import ctypes as c
from ctypes import wintypes as w
import json
import os
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_windows_job import WindowsJobProcess, ProcessLaunchError
from cslvpn_client.service_openvpn_peer_windows import verify_loopback_peer

SCRIPT = str(Path(__file__).resolve())

if len(sys.argv) > 1 and sys.argv[1] == 'server':
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(('127.0.0.1', 0)); listener.listen(1)
    path = Path(sys.argv[2]); temp = path.with_suffix('.tmp')
    temp.write_text(str(listener.getsockname()[1]), encoding='ascii'); os.replace(temp, path)
    conn, _ = listener.accept()
    with conn:
        time.sleep(90)
    raise SystemExit(0)
if len(sys.argv) > 1 and sys.argv[1] == 'grandchild':
    time.sleep(90)
    raise SystemExit(0)
if len(sys.argv) > 1 and sys.argv[1] == 'child':
    child = subprocess.Popen([sys.executable, SCRIPT, 'grandchild'], creationflags=0x08000000)
    path = Path(sys.argv[2])
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps({'parent': os.getpid(), 'child': child.pid}), encoding='ascii')
    os.replace(temp, path)
    time.sleep(90)
    raise SystemExit(0)
if len(sys.argv) > 1 and sys.argv[1] == 'owner':
    p = WindowsJobProcess.start(sys.executable, [SCRIPT, 'child', sys.argv[2]], cwd=str(Path(sys.argv[2]).parent))
    time.sleep(90)  # keep the sole job handle until this process is terminated
    raise SystemExit(0)

k = c.WinDLL('kernel32', use_last_error=True)
k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]; k.OpenProcess.restype = w.HANDLE
k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]; k.WaitForSingleObject.restype = w.DWORD
k.TerminateProcess.argtypes = [w.HANDLE, w.UINT]; k.TerminateProcess.restype = w.BOOL
k.CloseHandle.argtypes = [w.HANDLE]; k.CloseHandle.restype = w.BOOL


def read_pids(path):
    end = time.monotonic() + 20
    while time.monotonic() < end:
        if path.exists():
            info = json.loads(path.read_text(encoding='ascii'))
            return info['parent'], info['child']
        time.sleep(.05)
    raise RuntimeError('job child did not report PIDs')


def handles(pids):
    result = []
    try:
        for pid in pids:
            handle = k.OpenProcess(0x00100000 | 0x0001, False, pid)  # SYNCHRONIZE, terminate for test cleanup
            if not handle: raise OSError(c.get_last_error(), 'cannot open test process')
            result.append(handle)
        return result
    except BaseException:
        for handle in result: k.CloseHandle(handle)
        raise


def assert_gone(items):
    for handle in items:
        if k.WaitForSingleObject(handle, 10000) != 0: raise RuntimeError('job member did not exit')


def dispose(items):
    for handle in items:
        if k.WaitForSingleObject(handle, 0) == 258:
            k.TerminateProcess(handle, 1)
            k.WaitForSingleObject(handle, 5000)
        k.CloseHandle(handle)


with tempfile.TemporaryDirectory(prefix='csl-job-ci-') as directory:
    cwd = str(Path(directory).resolve())
    path = Path(cwd) / 'normal.json'
    process = None
    items = []
    try:
        process = WindowsJobProcess.start(sys.executable, [SCRIPT, 'child', str(path)], cwd=cwd)
        pids = read_pids(path)
        if pids[0] != process.pid or not process.running(): raise RuntimeError('wrong root process')
        items = handles(pids)
        if not process.shutdown(15): raise RuntimeError('job shutdown timed out')
        if process.running() or not process.shutdown(0): raise RuntimeError('job shutdown not idempotent')
        assert_gone(items)
    except ProcessLaunchError as error:
        error.process.shutdown(15)
        raise
    finally:
        if process is not None: process.shutdown(15)
        dispose(items)
    print('Windows JOB_LIST explicit shutdown: original and child process handles signaled')

    # A real loopback connection to a distinct owned process. Never send secrets
    # before checking the exact tuple's server PID against the live handle.
    portfile = Path(cwd) / 'port.txt'
    server = None
    try:
        server = WindowsJobProcess.start(sys.executable, [SCRIPT, 'server', str(portfile)], cwd=cwd)
        deadline = time.monotonic() + 15
        while not portfile.exists():
            if time.monotonic() >= deadline: raise RuntimeError('test listener not started')
            time.sleep(.05)
        with socket.create_connection(('127.0.0.1', int(portfile.read_text())), timeout=5) as connection:
            verify_loopback_peer(connection, server)
            class WrongProcess:
                pid = os.getpid()
                def running(self): return True
            try:
                verify_loopback_peer(connection, WrongProcess())
                raise RuntimeError('wrong management peer accepted')
            except PermissionError:
                pass
    except ProcessLaunchError as error:
        error.process.shutdown(15)
        raise
    finally:
        if server is not None and not server.shutdown(15): raise RuntimeError('listener shutdown timed out')
    print('Windows TCP owner table: owned management peer accepted, other PID rejected')

    path = Path(cwd) / 'crash.json'
    owner = subprocess.Popen([sys.executable, SCRIPT, 'owner', str(path)], creationflags=0x08000000)
    items = []
    try:
        items = handles(read_pids(path))
        owner.kill(); owner.wait(timeout=10)
        assert_gone(items)
    finally:
        if owner.poll() is None: owner.kill(); owner.wait(timeout=10)
        dispose(items)
    print('Windows unnamed kill-on-close job: owner termination stopped both test processes')
