#!/usr/bin/env python3
"""Disposable Windows GitHub runner only: two real WireGuard peers, loopback.

Called by smoke-wireguard-loopback.ps1 after it creates fresh CI-only tunnels.
Uses generated test public keys, never prints configuration or key material.
This is a primitive smoke test, not an integration of automatic office mode.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'client'))
from cslvpn_client.service_wireguard_probe import observe_attempt, single_peer_handshake


def main():
    if os.name != 'nt' or os.environ.get('GITHUB_ACTIONS') != 'true' or len(sys.argv) != 3:
        raise RuntimeError('disposable Windows GitHub runner only')
    peer_a, peer_b = sys.argv[1:]
    wg = Path(os.environ['ProgramFiles']) / 'WireGuard' / 'wg.exe'
    if not wg.is_file(): raise RuntimeError('WireGuard test tool missing')

    def read(name, peer):
        result = subprocess.run([str(wg), 'show', name, 'latest-handshakes'],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=5, check=False)
        if result.returncode != 0: return None
        return single_peer_handshake(result.stdout, peer)

    def send():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            return s.sendto(b'CSL CI WireGuard handshake probe', ('10.239.253.18', 59991)) > 0

    outcome = observe_attempt(threading.Event(), send_probe=send,
        read_handshake=lambda: read('csl-ciwga', peer_a), timeout=30, interval=1)
    if outcome != 'verified':
        raise RuntimeError('CI WireGuard loopback handshake not verified: ' + outcome)
    # Prove the second real adapter also reports the expected peer. A may be
    # verified slightly before B processes the first encrypted data packet.
    second = observe_attempt(threading.Event(), send_probe=send,
        read_handshake=lambda: read('csl-ciwgb', peer_b), timeout=10, interval=1)
    if second != 'verified':
        raise RuntimeError('CI WireGuard responder handshake not verified: ' + second)
    print('Two real Windows WireGuard peers completed authenticated loopback handshake: OK')


if __name__ == '__main__':
    main()
