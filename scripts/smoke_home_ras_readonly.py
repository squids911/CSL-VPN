"""Call the real RasEnumConnectionsW without creating or touching connections.

This is a native API preflight, not a dial, a test of cleanup, or proof that
RAS is idle machine-wide. Names, handles, phonebook paths, and GUIDs are never
printed. The runner's access context limits what Windows may enumerate.
"""
from __future__ import annotations

import ctypes as c
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.windows_network import RasConn, U32


def count_connections(enum):
    capacity = 1
    for _ in range(4):
        if capacity > 1024:
            raise ValueError('too many RAS connections')
        entries = (RasConn * capacity)()
        entries[0].size = c.sizeof(RasConn)
        size, count = U32(c.sizeof(entries)), U32()
        code = int(enum(entries, c.byref(size), c.byref(count)))
        if code == 0:
            if count.value > capacity:
                raise ValueError('invalid RAS count')
            return count.value
        if code != 603:
            raise OSError(code, 'RAS enumeration failed')
        capacity = max(capacity + 1, (size.value + c.sizeof(RasConn) - 1) // c.sizeof(RasConn))
    raise OSError('RAS enumeration did not stabilize')


def main():
    if os.name != 'nt':
        print('::error::HOME RAS enumeration requires Windows')
        return 1
    try:
        api = c.WinDLL('rasapi32', use_last_error=True)
        enum = api.RasEnumConnectionsW
        enum.argtypes = [c.POINTER(RasConn), c.POINTER(U32), c.POINTER(U32)]
        enum.restype = U32
        count = count_connections(enum)
    except (OSError, ValueError, TypeError, AttributeError):
        print('::error::HOME real RAS enumeration failed or was inaccessible')
        return 1
    print(f'::notice::HOME real RasEnumConnectionsW succeeded; visible_connections={count}')
    print('Read-only preflight: no RAS dial, VPN handshake, profile creation or cleanup was tested.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
