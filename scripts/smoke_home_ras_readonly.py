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


def classify_connections(entries, state_reader):
    """Map each enumerated handle to a fixed state name; never return the handle.

    A null handle in an enumerated entry is a fixed category, not a connection
    to report: it means RAS returned an entry that cannot be queried.
    """
    if type(entries) not in (list, tuple) or len(entries) > 1024:
        raise ValueError('invalid RAS entries')
    counts = {}
    for entry in entries:
        handle = getattr(entry, 'handle', None)
        if not handle:
            name = 'null-handle'
        else:
            try:
                state = int(state_reader(handle))
            except (OSError, ValueError, TypeError, AttributeError):
                state = None
            if state == 0x2000:
                name = 'connected'
            elif state == 0x2001:
                name = 'disconnected'
            elif state is None:
                name = 'unknown'
            else:
                name = 'other'
        counts[name] = counts.get(name, 0) + 1
    return tuple((name, counts[name]) for name in sorted(counts))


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
    # Which lifecycle state each visible handle is in; handles are never printed.
    try:
        entries = (RasConn * max(count, 1))()
        entries[0].size = c.sizeof(RasConn)
        size, total = U32(c.sizeof(entries)), U32()
        status = api.RasGetConnectStatusW
        status.argtypes = [c.c_void_p, c.c_void_p]
        status.restype = U32

        def read_state(handle):
            buffer = c.create_string_buffer(1024)
            c.c_uint32.from_buffer(buffer, 0).value = 1024
            error = int(status(handle, buffer))
            if error:
                raise OSError(error)
            return int(c.c_uint32.from_buffer(buffer, 4).value)

        if int(enum(entries, c.byref(size), c.byref(total))) == 0 and total.value <= count:
            states = classify_connections(list(entries[:total.value]), read_state)
            text = ','.join(f'{name}:{n}' for name, n in states) or 'none'
            print(f'::notice::HOME RAS connection states: {text}')
            if any(name in ('null-handle', 'unknown') for name, _ in states):
                print('::warning::HOME RAS enumeration returned handles that cannot be queried')
        else:
            print('::warning::HOME RAS connection states unavailable')
    except (OSError, ValueError, TypeError, AttributeError):
        print('::warning::HOME RAS connection states unavailable')
    print('Read-only preflight: no RAS dial, VPN handshake, profile creation or cleanup was tested.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
