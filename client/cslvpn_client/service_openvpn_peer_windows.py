"""Experimental Windows TCP peer verification for OpenVPN management.

Checks the server half of the exact established IPv4 loopback TCP tuple via
GetExtendedTcpTable and compares its PID to a still-live process handle retained
by the caller. It does not verify image path/signature, ACLs, shared/duplicated
socket handles, or protect a channel after this check. It is not wired to the
installed service. A management password by itself is not peer authentication.
"""
import ctypes as c
from ctypes import wintypes as w
import socket
import struct


class _Row(c.Structure):
    _fields_ = [(x, w.DWORD) for x in ('state', 'local_address', 'local_port',
                                       'remote_address', 'remote_port', 'pid')]


def _api():
    if not hasattr(c, 'WinDLL'): raise RuntimeError('Windows TCP owner API required')
    ip = c.WinDLL('iphlpapi', use_last_error=True)
    ip.GetExtendedTcpTable.argtypes = [c.c_void_p, c.POINTER(w.DWORD), w.BOOL, w.ULONG, w.DWORD, w.ULONG]
    ip.GetExtendedTcpTable.restype = w.DWORD
    return ip


def _port(raw):
    return socket.ntohs(raw & 0xffff)


def _address(raw):
    return socket.inet_ntoa(struct.pack('=I', raw))


def _rows(api=None):
    api = api or _api()
    size = w.DWORD()
    result = api.GetExtendedTcpTable(None, c.byref(size), False, socket.AF_INET, 5, 0)  # OWNER_PID_ALL
    if result not in (0, 122): raise OSError(result, 'TCP owner table unavailable')
    for _ in range(4):
        if not 4 <= size.value <= 16 * 1024 * 1024: raise OSError('invalid TCP table size')
        buffer = c.create_string_buffer(size.value)
        capacity = size.value
        result = api.GetExtendedTcpTable(buffer, c.byref(size), False, socket.AF_INET, 5, 0)
        if result == 122: continue
        if result: raise OSError(result, 'TCP owner table unavailable')
        count = c.cast(buffer, c.POINTER(w.DWORD)).contents.value
        offset = c.sizeof(w.DWORD)
        if count > (capacity - offset) // c.sizeof(_Row): raise OSError('invalid TCP owner table')
        entries = c.cast(c.byref(buffer, offset), c.POINTER(_Row))
        return [(int(row.state), _address(row.local_address), _port(row.local_port),
                 _address(row.remote_address), _port(row.remote_port), int(row.pid))
                for row in entries[:count]]
    raise OSError('TCP owner table changed repeatedly')


def peer_matches(rows, local, remote, expected_pid):
    """Match the remote endpoint's established row, not a listener-only row."""
    if (type(expected_pid) is not int or expected_pid <= 0 or type(local) is not tuple or type(remote) is not tuple
            or len(local) != 2 or len(remote) != 2 or local[0] != '127.0.0.1' or remote[0] != '127.0.0.1'
            or type(local[1]) is not int or type(remote[1]) is not int
            or not 1 <= local[1] <= 65535 or not 1 <= remote[1] <= 65535):
        raise ValueError('invalid management socket identity')
    matches = [row[5] for row in rows if len(row) == 6 and row[:5] ==
               (5, remote[0], remote[1], local[0], local[1])]
    return len(matches) == 1 and matches[0] == expected_pid


def verify_loopback_peer(channel, process, *, table=_rows):
    """Return only after matching a still-live owned process; otherwise raise.

    Caller must hold the actual process handle throughout the use of the
    socket and must terminate the session if the channel/owner changes.
    """
    if channel.family != socket.AF_INET or channel.type & socket.SOCK_STREAM != socket.SOCK_STREAM:
        raise ValueError('invalid management socket')
    local, remote = channel.getsockname(), channel.getpeername()
    if not process.running(): raise RuntimeError('OpenVPN process is not running')
    if not peer_matches(table(), local, remote, process.pid):
        raise PermissionError('management peer identity mismatch')
    if not process.running(): raise RuntimeError('OpenVPN process exited during verification')
