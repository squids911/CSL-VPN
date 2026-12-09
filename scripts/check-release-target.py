#!/usr/bin/env python3
"""Preflight for creating a *new draft* GitHub release, never updating one.

The checkout must include tags. This is a conservative preflight, not an
atomic reservation: a concurrent tag/release creation can still race it.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import urllib.error
import urllib.request


def check_tag(tag: str, expected: str, run=subprocess.run) -> None:
    if not re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', tag):
        raise ValueError('invalid release tag')
    if not re.fullmatch(r'[0-9a-f]{40}', expected):
        raise ValueError('invalid expected commit')
    ref = 'refs/tags/' + tag
    result = run(['git', 'show-ref', '--verify', '--quiet', ref], check=False)
    if result.returncode == 1:
        return  # release action may create the tag at the explicitly pinned commit
    if result.returncode != 0:
        raise RuntimeError('unable to verify existing tag')
    resolved = run(['git', 'rev-parse', '--verify', ref + '^{commit}'], check=False,
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if resolved.returncode != 0 or resolved.stdout.strip() != expected.encode('ascii'):
        raise RuntimeError('existing tag does not point to the tested commit')


def check_no_release(repository: str, tag: str, token: str, open_url=urllib.request.urlopen) -> None:
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository):
        raise ValueError('invalid GitHub repository')
    if not re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', tag):
        raise ValueError('invalid release tag')
    if not token:
        raise ValueError('GitHub token unavailable')
    url = f'https://api.github.com/repos/{repository}/releases/tags/{tag}'
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token,
        'Accept': 'application/vnd.github+json', 'User-Agent': 'cslvpn-release-preflight'})
    try:
        with open_url(request, timeout=20):
            pass
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return
        raise RuntimeError('GitHub release lookup failed') from None
    except (OSError, TimeoutError):
        raise RuntimeError('GitHub release lookup failed') from None
    raise RuntimeError('release already exists; refusing to modify it')


def main() -> int:
    try:
        tag, commit = os.environ['RELEASE_TAG'], os.environ['RELEASE_COMMIT']
        check_tag(tag, commit)
        check_no_release(os.environ['GITHUB_REPOSITORY'], tag, os.environ['GH_TOKEN'])
    except (ValueError, KeyError, OSError, RuntimeError):
        print('Release target preflight failed; no existing release will be modified.', file=sys.stderr)
        return 1
    print('Release target preflight passed for a new draft.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
