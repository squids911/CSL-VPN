"""HOME-only live route and single ICMP probe, with strictly redacted output.

The probe target is inferred as the first IPv4 host of the sole connected
WireGuard network. That convention does not prove the address is its server.
A ping is sent only if Windows selects the interface owning the profile IP.
No raw snapshot, IPs, command output, or exception details are published.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import query_application_snapshot

_PRIVATE = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
_ROUTE_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
try {
  $d = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $ip = @(Get-NetIPAddress -IPAddress $d.client -AddressFamily IPv4 -ErrorAction Stop)
  $routes = @(Find-NetRoute -RemoteIPAddress $d.target -ErrorAction Stop | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' })
  if ($ip.Count -ne 1 -or $routes.Count -ne 1) { [Console]::Write('unknown'); exit 0 }
  if ([int]$ip[0].InterfaceIndex -eq [int]$routes[0].InterfaceIndex) { [Console]::Write('match') }
  else { [Console]::Write('different') }
} catch { [Console]::Write('unknown') }
'''


def choose_target(snapshot):
    """Only one connected, nontruncated private IPv4 WireGuard profile."""
    if type(snapshot) is not dict or snapshot.get('truncated') is not False:
        return None
    networks = snapshot.get('networks')
    if type(networks) is not list or len(networks) != 1 or type(networks[0]) is not dict:
        return None
    n = networks[0]
    tunnel = n.get('tunnel')
    if n.get('protocol') != 'wireguard' or type(tunnel) is not dict or tunnel.get('state') != 'connected':
        return None
    try:
        net = ipaddress.ip_network(n.get('network_cidr'), strict=True)
        client = ipaddress.ip_address(n.get('vpn_ip'))
        if (net.version != 4 or client.version != 4 or not 16 <= net.prefixlen <= 30
                or not any(net.subnet_of(parent) for parent in _PRIVATE) or client not in net):
            return None
        target = net.network_address + 1
        if client == target or client in (net.network_address, net.broadcast_address):
            return None
        return str(client), str(target)
    except (TypeError, ValueError):
        return None


def windows_route(client, target):
    root = os.environ.get('SystemRoot')
    if not root:
        return 'unknown'
    exe = Path(root) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
    encoded = base64.b64encode(_ROUTE_SCRIPT.encode('utf-16-le')).decode('ascii')
    try:
        proc = subprocess.run([str(exe), '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
            input=json.dumps({'client': client, 'target': target}).encode('ascii'), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=20, check=False)
        result = proc.stdout.decode('ascii', errors='strict').strip()
        return result if proc.returncode == 0 and result in ('match', 'different') else 'unknown'
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return 'unknown'


def windows_ping(target):
    root = os.environ.get('SystemRoot')
    if not root:
        return 'unknown'
    exe = Path(root) / 'System32' / 'PING.EXE'
    try:
        proc = subprocess.run([str(exe), '-n', '1', '-w', '1500', target], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
        return 'success' if proc.returncode == 0 else 'failed'
    except (OSError, subprocess.TimeoutExpired):
        return 'unknown'


def check(snapshot, route, ping):
    target = choose_target(snapshot)
    if target is None:
        return 'unknown', 'not-run'
    client, server_candidate = target
    result = route(client, server_candidate)
    if result not in ('match', 'different'):
        return 'unknown', 'not-run'
    if result != 'match':
        return 'different', 'not-run'
    response = ping(server_candidate)
    if response not in ('success', 'failed'):
        response = 'unknown'
    return 'match', response


def main():
    if os.name != 'nt':
        print('::error::HOME live route check requires Windows', flush=True)
        return 1
    try:
        result, ping = check(query_application_snapshot(), windows_route, windows_ping)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, TimeoutError):
        result, ping = 'unknown', 'not-run'
    print(f'::notice::HOME route first-subnet-host: vpn_interface={result}; ping={ping}', flush=True)
    if result == 'unknown':
        print('::warning::Route not verified; no conclusion about VPN connectivity', flush=True)
    elif result == 'different':
        print('::warning::OS selected a different interface; ping was not sent', flush=True)
    elif ping != 'success':
        print('::warning::VPN route selected but ping did not confirm reachability', flush=True)
    else:
        print('Route matches the profile interface and one ICMP echo succeeded. Target is an inferred first host, not an authenticated server.', flush=True)
    # Observations may be indeterminate; report them without fabricating a
    # successful route. This is diagnostic, not a release-gating VPN test.
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
