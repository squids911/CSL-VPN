#!/usr/bin/env python3
"""Fail closed if a release label disagrees with the version inside the client."""
from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path


# 0.3.2 was already installed experimentally on HOME. A release must use a
# newer version; reusing the number would make upgrades/rollback ambiguous.
_INSTALLED_EXPERIMENTAL_FLOOR = (0, 3, 2)


def check(version: str, root: Path) -> None:
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
        raise ValueError('release version must be a numeric X.Y.Z')
    if tuple(int(part) for part in version.split('.')) <= _INSTALLED_EXPERIMENTAL_FLOOR:
        raise ValueError('release version must be newer than the installed experimental 0.3.2')
    tree = ast.parse((root / 'client/cslvpn_client/settings.py').read_text(encoding='utf-8'))
    assignments = [node.value for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'CLIENT_VERSION'
                           for target in node.targets)]
    if len(assignments) != 1:
        raise ValueError('CLIENT_VERSION must have exactly one assignment')
    runtime = ast.literal_eval(assignments[0])
    project = tomllib.loads((root / 'client/pyproject.toml').read_text(encoding='utf-8'))['project']['version']
    if runtime != version or project != version:
        raise ValueError(f'release {version} differs from client runtime {runtime!r} or project {project!r}')


def main() -> int:
    try:
        if len(sys.argv) != 2:
            raise ValueError('expected exactly one release version')
        check(sys.argv[1], Path(__file__).resolve().parents[1])
    except (ValueError, SyntaxError, OSError, KeyError, TypeError) as exc:
        print(f'Release version check failed: {exc}', file=sys.stderr)
        return 1
    print(f'Release version matches client: {sys.argv[1]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
