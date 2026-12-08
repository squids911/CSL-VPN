#!/usr/bin/env python3
"""Disposable Windows CI only: real adapter, prototype auto driver, test keys.

The platform below intentionally stores a synthetic CI configuration in the
runner temp directory. It is NOT the production Windows platform, and this is
not evidence for SYSTEM/DPAPI, binary trust, network roaming or production.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'client'))
from cslvpn_client.service_owned_wireguard_auto import AutoOwnedWireGuardDriver
from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal
from cslvpn_client.service_wireguard_probe import observe_attempt, single_peer_handshake


class MemoryJournal:
    def __init__(self): self.raw = None
    def read(self): return self.raw
    def write_durable(self, raw): self.raw = raw


class CiWireGuardPlatform:
    """Test-only adapter; assumes an empty disposable CI runner."""
    def __init__(self, directory):
        self.directory = directory
        self.wg = Path(os.environ['ProgramFiles']) / 'WireGuard' / 'wg.exe'
        self.wireguard = self.wg.with_name('wireguard.exe')
        self.attempts = []

    def _call(self, argv, timeout=45):
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=False).returncode

    def _exists(self, name):
        code = self._call(['sc.exe', 'query', 'WireGuardTunnel$' + name], timeout=5)
        if code not in (0, 1060): raise RuntimeError('test service query unavailable')
        return code == 0

    def available(self, name):
        return not self._exists(name) and not (self.directory / (name + '.conf')).exists()

    def install(self, name, config):
        if not self.available(name): raise RuntimeError('test service already exists')
        # Only synthetic keys exist in this disposable CI fixture.
        path = self.directory / (name + '.conf')
        path.write_text(config, encoding='utf-8')
        self.attempts.append(name)
        if self._call([str(self.wireguard), '/installtunnelservice', str(path)]) != 0:
            raise RuntimeError('test tunnel install failed')
        deadline = time.monotonic() + 30
        while self._call([str(self.wg), 'show', name, 'latest-handshakes'], timeout=5) != 0:
            if time.monotonic() >= deadline: raise RuntimeError('test adapter not ready')
            time.sleep(.2)

    def uninstall(self, name):
        if self._exists(name):
            if self._call([str(self.wireguard), '/uninstalltunnelservice', name]) != 0:
                raise RuntimeError('test tunnel uninstall failed')
        # SCM deletion can be deferred after uninstall while handles close.
        # Keep ownership and do not start another adapter until it disappears.
        deadline = time.monotonic() + 30
        while self._exists(name):
            if time.monotonic() >= deadline: raise RuntimeError('test service remains')
            time.sleep(.2)

    def remove_config(self, name):
        (self.directory / (name + '.conf')).unlink(missing_ok=True)

    def alive(self, name): return self._exists(name)


def report_candidates(phase, results, attempts):
    # Only fixed labels/counts; never print wg output, keys or OS error text.
    if phase not in ('fallback', 'public'):
        raise ValueError('invalid CI phase')
    safe = [v if type(v) is str and v in ('verified', 'timeout', 'unknown') else 'invalid'
            for v in results[:4]]
    print(f'::notice::CI WireGuard {phase}: outcomes={",".join(safe) or "none"}; attempts={int(attempts)}', flush=True)


def main():
    if os.name != 'nt' or os.environ.get('GITHUB_ACTIONS') != 'true' or len(sys.argv) != 2:
        raise RuntimeError('disposable Windows GitHub runner only')
    config_path = Path(sys.argv[1]).resolve(strict=True)
    temp = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    if not config_path.is_relative_to(temp) or config_path.name != 'csl-ciwga.conf':
        raise RuntimeError('unexpected CI test configuration path')
    original = config_path.read_text(encoding='utf-8')
    if original.count('Endpoint = 127.0.0.1:51889') != 1 or original.count('AllowedIPs = 10.239.253.18/32') != 1:
        raise RuntimeError('unexpected CI test configuration')
    # Production profile validation intentionally forbids ListenPort. The
    # client can use an ephemeral port; B learns it from the authenticated peer.
    if original.count('ListenPort = 51888') != 1: raise RuntimeError('unexpected CI listen port')
    config = original.replace('ListenPort = 51888\n', '')
    config = config.replace('AllowedIPs = 10.239.253.18/32',
                            'AllowedIPs = 10.239.253.0/24, 10.239.254.0/24')
    # Keep the correct port, but make the public trial unreachable. The office
    # variant substitutes 10.239.254.1, a CI-only loopback alias of the same VM.
    config = config.replace('Endpoint = 127.0.0.1:51889', 'Endpoint = 192.0.2.1:51889')
    profile = SimpleNamespace(enrolled=True, protocol='wireguard',
        configs={'wireguard': {'config': config}}, vpn_ip='10.239.253.17',
        network_cidr='10.239.253.0/24', office_host='10.239.254.1')
    platform = CiWireGuardPlatform(config_path.parent)
    journal = TunnelOwnershipJournal(MemoryJournal())
    results = []

    def probe(name, peer, cancel):
        def send():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                # .18 is assigned locally to B; Windows may deliver to B
                # without traversing A. An unassigned address in A's allowed
                # prefix forces the packet into A and triggers its handshake.
                return s.sendto(b'CSL CI auto endpoint probe', ('10.239.253.19', 59991)) > 0
        def read():
            cmd = [str(platform.wg), 'show', name, 'latest-handshakes']
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=5, check=False)
            if result.returncode != 0: return None
            return single_peer_handshake(result.stdout, peer)
        # No responder listens on the CI-only blackholed 192.0.2.1:51889; only a reliable negative
        # after sending permits a second attempt.
        outcome = observe_attempt(cancel, send_probe=send, read_handshake=read,
                                  timeout=6, interval=1)
        results.append(outcome)
        print('::notice::CI candidate', len(results), 'handshake outcome:', outcome, flush=True)
        return outcome

    driver = AutoOwnedWireGuardDriver(journal, platform, lambda _: profile, probe=probe)
    handle = None
    try:
        handle = driver.connect('office', threading.Event())
        if results != ['timeout', 'verified'] or len(platform.attempts) != 2:
            report_candidates('fallback', results, len(platform.attempts))
            raise RuntimeError('unexpected automatic CI candidate sequence')
        if journal.entries() != {'office': handle.name}:
            raise RuntimeError('incorrect automatic CI ownership')
        driver.disconnect('office', handle)
        handle = None
        if journal.entries(): raise RuntimeError('automatic CI journal not empty')
        print('Prototype automatically selected office after real public timeout: OK')

        # A second independent connection represents the external-network path:
        # public endpoint works and the office candidate must not be started.
        profile.configs['wireguard']['config'] = config.replace(
            'Endpoint = 192.0.2.1:51889', 'Endpoint = 127.0.0.1:51889')
        results.clear()
        handle = driver.connect('office', threading.Event())
        if results != ['verified'] or len(platform.attempts) != 3:
            report_candidates('public', results, len(platform.attempts))
            raise RuntimeError('public candidate was not selected directly')
        driver.disconnect('office', handle)
        handle = None
        if journal.entries(): raise RuntimeError('automatic CI journal not empty')
        print('Prototype selected reachable public endpoint without fallback: OK')
    finally:
        # Disposable CI only; never use name-prefix cleanup on a real machine.
        for name in platform.attempts:
            platform.uninstall(name)
            platform.remove_config(name)


if __name__ == '__main__':
    main()
