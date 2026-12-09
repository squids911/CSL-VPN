"""Pinned Windows installer downloads; hashes must match build deps.json.

Hashes identify particular upstream bytes, not a signature or proof the source
was uncompromised. A private temporary directory reduces filename collisions;
other processes running as the same user can still interfere with execution.
"""
from __future__ import annotations

import hashlib
import hmac
import urllib.request
from pathlib import Path

WIREGUARD_URL = 'https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi'
WIREGUARD_SHA256 = '76fcec042c5989c5b816cd32eaed1e5b1c3b998a4b1c9eca55f299e3314ef7e4'
SOFTETHER_URL = ('https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/releases/download/'
                 'v4.44-9807-rtm/softether-vpnclient-v4.44-9807-rtm-2025.04.16-windows-x86_x64-intel.exe')
SOFTETHER_SHA256 = 'ab006331f1f646bc319585088239d55bc54ecde5c269009268e9598307da7a44'
_MAX_BYTES = 100 * 1024 * 1024
_INSTALLERS = {
    'wireguard': (WIREGUARD_URL, WIREGUARD_SHA256, 'wireguard-amd64.msi'),
    'softether': (SOFTETHER_URL, SOFTETHER_SHA256, 'softether-vpnclient.exe'),
}


def download_installer(kind: str, directory: Path, *, _open=urllib.request.urlopen) -> Path:
    """Fetch once, check the complete SHA-256 and only return a verified file."""
    if kind not in _INSTALLERS:
        raise ValueError('unknown Windows installer')
    url, expected, filename = _INSTALLERS[kind]
    path = Path(directory) / filename
    total, digest, created = 0, hashlib.sha256(), False
    try:
        # A caller creates a fresh private temporary directory. Exclusive create
        # avoids overwriting any pre-existing file; never delete a collision.
        with path.open('xb') as out:
            created = True
            with _open(url, timeout=30) as response:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_BYTES:
                        raise ValueError('Windows installer exceeds size limit')
                    digest.update(chunk)
                    out.write(chunk)
        if not total or not hmac.compare_digest(digest.hexdigest(), expected):
            raise ValueError('Windows installer SHA-256 mismatch')
        return path
    except BaseException:
        if created:
            try: path.unlink(missing_ok=True)
            except OSError: pass
        raise
