"""Disposable hosted Windows CI only: native callbacks + test loopback alias.

This does NOT test real sleep/resume or distinguish physical from VPN changes.
It must never run on WORK, HOME, a production machine or a persistent runner.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

if sys.platform != 'win32' or os.environ.get('GITHUB_ACTIONS') != 'true' or not os.environ.get('RUNNER_TEMP'):
    raise SystemExit('Disposable GitHub Windows runner only')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_windows_events import WindowsChangeHints

ADDRESS = '10.239.254.6'

def ps(command):
    proc = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                          capture_output=True, timeout=45)
    if proc.returncode != 0:
        # Do not print arbitrary process output.
        raise RuntimeError('CI network command failed')

monitor = WindowsChangeHints()
created = False
try:
    ps("if (Get-NetIPAddress -IPAddress '10.239.254.6' -ErrorAction SilentlyContinue) { exit 9 }")
    monitor.take()
    created = True  # a failed creation may still leave a side effect
    ps("$ErrorActionPreference='Stop'; New-NetIPAddress -InterfaceIndex 1 "
       "-IPAddress '10.239.254.6' -PrefixLength 32 -SkipAsSource $true "
       "-PolicyStore ActiveStore | Out-Null")
    deadline = time.monotonic() + 10
    observed = False
    while time.monotonic() < deadline:
        if 'network' in monitor.take():
            observed = True
            break
        time.sleep(.1)
    if not observed:
        raise AssertionError('No native network-change hint observed')
    print('Native network change hint observed; VPN and real sleep not tested')
finally:
    try:
        if created:
            ps("$ErrorActionPreference='Stop'; $a=Get-NetIPAddress -IPAddress '10.239.254.6' "
               "-InterfaceIndex 1 -ErrorAction SilentlyContinue; "
               "if ($a) { $a | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop }; "
               "if (Get-NetIPAddress -IPAddress '10.239.254.6' -InterfaceIndex 1 -ErrorAction SilentlyContinue) { exit 9 }")
    finally:
        monitor.close()
