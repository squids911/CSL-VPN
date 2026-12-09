"""Read-only HOME L2TP diagnostics; never changes VPN, profile, service or network.

Event log: Windows writes RasClient events (e.g. 20222 dial attempt, 20227
failed dial with a numeric error code). Only the source, event id, level and the
numeric error code are summarized; messages, user names, connection names,
addresses and GUIDs are dropped before output. Event log reading can fail for
permissions - that is reported as a fixed category, not as an L2TP diagnosis.

Host state: the configuration bit ``AssumeUDPEncapsulationContextOnSendRule``
under ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent`` is read with a
plain query (no create, no write). It is 0/absent by default; 1 allows a server
behind NAT, 2 allows client and server behind NAT. This value is reported, never
changed, because changing it needs administrator rights and a reboot.

Nothing here proves a handshake, a route or working traffic.
"""
from __future__ import annotations

import ctypes
import os
import sys

_EVENT_LOG_QUERY = 0x0004  # EVENT_LOG_BACKWARDS_READ | EVENT_LOG_SEQUENTIAL_READ
_CHANNEL = 'Application'
_SOURCE = 'RasClient'
# Fixed ids only; 20222 attempt, 20227 failure. Everything else is `other`.
_DIAL = 20222
_FAILED = 20227
_LEVELS = {1: 'critical', 2: 'error', 3: 'warning', 4: 'information', 5: 'verbose'}
_KNOWN_CODES = frozenset((0, 691, 720, 721, 722, 723, 726, 728, 741, 742, 757, 766, 768, 769,
                          781, 786, 787, 788, 789, 790, 791, 792, 793, 794, 795, 796, 797, 798,
                          799, 800, 801, 802, 803, 804, 805, 806, 807, 809, 812, 819, 820, 829,
                          868, 869, 870, 13801, 13802, 13868, 13869, 13870, 13872, 13899))
_HINT = {
    691: 'credentials rejected by the server',
    720: 'PPP/IP protocol binding problem on the client',
    742: 'server does not allow this encryption level',
    789: 'IPsec negotiation error (PSK mismatch, firewall or NAT-T)',
    792: 'security negotiation timed out (IKE UDP 500/4500 blocked)',
    800: 'tunnel could not be established (server unreachable or IPsec parameters)',
    809: 'server not responding (firewall/NAT/router blocking, or server down)',
    812: 'server policy rejects the configured authentication method',
    13801: 'IPsec authentication failure (PSK mismatch)',
}
_MAX_RECORDS = 2000
_MAX_STRING = 4096


class _LogError(OSError):
    """Read failure with an optional Win32 error number for the fixed log line."""

    def __init__(self, message, win32=None):
        super().__init__(message)
        self.win32 = win32


class _EventRecord(ctypes.Structure):
    _fields_ = [('EventID', ctypes.c_ulong), ('Level', ctypes.c_ubyte),
                ('Reserved', ctypes.c_ubyte), ('Reserved2', ctypes.c_ushort),
                ('TimeCreated', ctypes.c_ulonglong), ('RecordId', ctypes.c_ulong),
                ('ProviderId', ctypes.c_ubyte * 16), ('Channel', ctypes.c_char * 16),
                ('Computer', ctypes.c_char * 17), ('UserId', ctypes.c_ubyte * 16),
                ('Version', ctypes.c_uint), ('Properties', ctypes.c_void_p),
                ('PropertyCount', ctypes.c_uint)]


def summarize_record(event_id, level, strings):
    """Return a fixed-shape summary of one RasClient record, secrets dropped."""
    if type(event_id) is not int or type(level) is not int or type(strings) is not tuple:
        raise ValueError('invalid event record')
    level_name = _LEVELS.get(level, 'other')
    code = None
    if event_id == _FAILED and strings and type(strings[-1]) is str:
        try:
            value = int(strings[-1].strip(), 10)
        except (TypeError, ValueError):
            value = None
        if value is not None and 0 <= value <= 0xFFFFFFFF:
            code = value
    if event_id == _DIAL:
        kind = 'dial-attempt'
    elif event_id == _FAILED:
        kind = 'dial-failed' if code is not None else 'dial-failed-unparsed'
    elif event_id == 20221:
        kind = 'connection-state'
    elif event_id == 20226:
        kind = 'link-established'
    else:
        kind = 'other'
    if code is None:
        code_text = 'unknown'
    elif code in _KNOWN_CODES:
        code_text = str(code)
    else:
        code_text = 'other'
    return kind, level_name, code_text


def summarize_events(records):
    """Aggregate summaries into counts; nothing identifying survives."""
    if type(records) not in (list, tuple) or len(records) > _MAX_RECORDS:
        raise ValueError('invalid record list')
    counts = {}
    for record in records:
        kind, level, code = summarize_record(*record)
        key = f'{kind}/{level}/code={code}'
        counts[key] = counts.get(key, 0) + 1
    return tuple((key, counts[key]) for key in sorted(counts))


def read_host_bit(read_value=None):
    """Read AssumeUDPEncapsulationContextOnSendRule without modifying it."""
    if read_value is None:
        def read_value():
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                    r'SYSTEM\CurrentControlSet\Services\PolicyAgent',
                                    0, winreg.KEY_QUERY_VALUE) as key:
                    value, kind = winreg.QueryValueEx(key, 'AssumeUDPEncapsulationContextOnSendRule')
            except FileNotFoundError:
                return None
            if kind != winreg.REG_DWORD:
                raise ValueError('unexpected registry type')
            return value
    try:
        value = read_value()
    except (OSError, ValueError):
        return 'unavailable'
    if value is None:
        return 'absent(0)'
    if type(value) is int and value in (0, 1, 2):
        return str(value)
    return 'other'


def _wide(pointer, length):
    """Copy at most `length` wide characters; control characters are replaced."""
    if not pointer or type(length) is not int or not 0 < length <= _MAX_STRING:
        raise ValueError('invalid wide string')
    text = ctypes.wstring_at(pointer, length)
    return ''.join(ch if ch.isprintable() else ' ' for ch in text).strip()


class _Variant(ctypes.Structure):
    # Layout of EVT_VARIANT: type, reserved, then an 8-byte aligned union.
    _fields_ = [('type', ctypes.c_ulong), ('reserved', ctypes.c_ulong),
                ('value', ctypes.c_void_p)]


def _record_strings(buffer, record, max_strings=8):
    """Copy the record's string substitutions; arrays and other types are skipped."""
    if type(max_strings) is not int or not 0 < max_strings <= 32:
        raise ValueError('invalid string limit')
    if not record.Properties or not 0 < record.PropertyCount <= max_strings * 4:
        return ()
    base = record.Properties - ctypes.addressof(buffer)
    size = ctypes.sizeof(_Variant)
    if base < 0 or base + size * record.PropertyCount > len(buffer):
        raise ValueError('variant array outside buffer')
    strings = []
    for index in range(record.PropertyCount):
        variant = _Variant.from_buffer(buffer, base + index * size)
        if variant.type != 1:  # EVT_VARIANT_TYPE_STRING only
            continue
        strings.append(_wide(variant.value, _MAX_STRING))
        if len(strings) >= max_strings:
            break
    return tuple(strings)


def _read_events(imports, limit, max_size=1 << 22):
    """Read up to `limit` Application records with the legacy Event Logging API."""
    if type(limit) is not int or not 0 < limit <= _MAX_RECORDS:
        raise ValueError('invalid record limit')
    handle = imports['OpenEventLogW'](None, _CHANNEL)
    if not handle:
        raise _LogError('event log unavailable', imports['GetLastError']())
    try:
        size = 4096
        while True:
            buffer = ctypes.create_string_buffer(size)
            used = ctypes.c_ulong()
            need = ctypes.c_ulong()
            if imports['ReadEventLogW'](handle, _EVENT_LOG_QUERY, 0, buffer, size,
                                        ctypes.byref(used), ctypes.byref(need)):
                break
            error = imports['GetLastError']()
            if error != 122:  # ERROR_INSUFFICIENT_BUFFER
                raise _LogError('event log read failed', error)
            if size >= max_size:
                raise _LogError('event log too large')
            size = min(max(need.value, size * 2), max_size)
        records = []
        offset = 0
        while offset + 4 <= used.value and len(records) < limit:
            length = ctypes.c_ulong.from_buffer(buffer, offset).value
            if length < ctypes.sizeof(_EventRecord) or offset + length > used.value:
                break
            record = _EventRecord.from_buffer(buffer, offset)
            if record.EventID in (_DIAL, _FAILED, 20221, 20226):
                records.append((int(record.EventID), int(record.Level),
                                _record_strings(buffer, record)))
            offset += length
        return tuple(records)
    finally:
        imports['CloseEventLog'](handle)


def _windows_imports():
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL('advapi32')
    kernel32 = ctypes.WinDLL('kernel32')
    advapi32.OpenEventLogW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
    advapi32.OpenEventLogW.restype = wintypes.HANDLE
    advapi32.ReadEventLogW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                       ctypes.c_void_p, wintypes.DWORD,
                                       ctypes.POINTER(wintypes.DWORD),
                                       ctypes.POINTER(wintypes.DWORD))
    advapi32.ReadEventLogW.restype = wintypes.BOOL
    advapi32.CloseEventLog.argtypes = (wintypes.HANDLE,)
    advapi32.CloseEventLog.restype = wintypes.BOOL
    kernel32.GetLastError.restype = wintypes.DWORD
    return {'OpenEventLogW': advapi32.OpenEventLogW, 'ReadEventLogW': advapi32.ReadEventLogW,
            'CloseEventLog': advapi32.CloseEventLog, 'GetLastError': kernel32.GetLastError}


def main(argv=None):
    if os.name != 'nt':
        print('::error::HOME L2TP diagnostics require Windows', flush=True)
        return 1
    limit = 200
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 2 and args[0] == '--limit':
        try:
            limit = int(args[1], 10)
        except ValueError:
            limit = 0
        if not 0 < limit <= _MAX_RECORDS:
            print('::error::invalid record limit', flush=True)
            return 2
    elif args:
        print('::error::invalid arguments', flush=True)
        return 2
    bit = read_host_bit()
    print(f'::notice::HOME NAT-T AssumeUDPEncapsulationContextOnSendRule={bit}', flush=True)
    try:
        records = _read_events(_windows_imports(), limit)
    except (OSError, ValueError, AttributeError, NotImplementedError) as error:
        code = getattr(error, 'win32', None) or getattr(error, 'winerror', None)
        print(f'::notice::HOME event log read failed; win32={code if type(code) is int else "unknown"}', flush=True)
        # Reading the log can require rights or the log can be disabled. Never
        # claim anything about L2TP on this path, and do not fail the job.
        print('::warning::HOME Application event log unreadable; no L2TP conclusion', flush=True)
        return 1
    try:
        summary = summarize_events(records)
    except ValueError:
        print('::error::HOME event records not understood; no L2TP conclusion', flush=True)
        return 1
    text = ','.join(f'{key}:{count}' for key, count in summary) or 'none'
    print(f'::notice::HOME RasClient history: scanned={len(records)}; {text}', flush=True)
    hints = sorted({_HINT[int(key.split('code=')[-1])] for key, _ in summary
                    if key.split('code=')[-1].isdigit() and int(key.split('code=')[-1]) in _HINT})
    for hint in hints:
        print(f'::warning::RasClient history contains code meaning: {hint}', flush=True)
    print('::warning::Event history only; no dial, handshake or traffic was attempted.', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
