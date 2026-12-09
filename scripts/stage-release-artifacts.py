#!/usr/bin/env python3
"""Collect a version-matching release candidate and compute SHA-256 hashes.

This validates names, counts and nonempty files, not signatures, provenance,
internal metadata, installer behavior or release readiness.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import sys
from pathlib import Path


def stage(version: str, source: Path, destination: Path) -> None:
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
        raise ValueError('invalid release version')
    if not source.is_dir() or source.is_symlink() or destination.exists() or destination.is_symlink():
        raise ValueError('invalid release staging directories')
    files = []
    for path in source.rglob('*'):
        if path.is_symlink():
            raise ValueError('symlinks are not release artifacts')
        if path.is_file():
            files.append(path)
        elif not path.is_dir():
            raise ValueError('unexpected release artifact')
    required = {
        'setup': re.compile(r'CSL-VPN-Setup-' + re.escape(version) + r'\.exe\Z'),
        'portable': re.compile(r'CSL-VPN\.exe\Z'),
        'deb': re.compile(r'cslvpn-client_' + re.escape(version) + r'_amd64\.deb\Z'),
        'rpm': re.compile(r'cslvpn-client-' + re.escape(version) + r'-1(?:\.[A-Za-z0-9_]+)*\.noarch\.rpm\Z'),
    }
    matched = {}
    for path in files:
        groups = [name for name, pattern in required.items() if pattern.fullmatch(path.name)]
        if len(groups) != 1 or groups[0] in matched or path.stat().st_size <= 0:
            raise ValueError('missing, duplicate, empty or unexpected release artifact')
        matched[groups[0]] = path
    if set(matched) != set(required):
        raise ValueError('missing, duplicate, empty or unexpected release artifact')
    destination.mkdir(parents=True, exist_ok=False)
    checksums = []
    for path in sorted(matched.values(), key=lambda item: item.name):
        copied = destination / path.name
        shutil.copyfile(path, copied)
        sha = hashlib.sha256()
        with copied.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                sha.update(chunk)
        checksums.append(f'{sha.hexdigest()}  {copied.name}\n')
    (destination / 'SHA256SUMS.txt').write_text(''.join(checksums), encoding='ascii', newline='\n')


def main() -> int:
    if len(sys.argv) != 4:
        print('expected version, artifact directory and new staging directory', file=sys.stderr)
        return 1
    try:
        stage(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
    except (ValueError, OSError):
        print('release artifact staging failed', file=sys.stderr)
        return 1
    print('Release artifact names and SHA-256 staged; authenticity and readiness require separate verification.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
