"""Read-only HOME L2TP diagnostics; never changes VPN, profile, service or network.

Event log: Windows writes RasClient events (e.g. 20222 dial attempt, 20227
failed dial with a numeric error code). Only the source, event id, level and the
numeric error code are summarized; messages, user names, connection names,
addresses and GUIDs are dropped before output. The history is read with
``wevtutil qe ... /f:xml`` and the XML is parsed in-process. Reading can fail for
permissions or when the log is disabled - that stays a fixed category and is
never an L2TP diagnosis.

Host state: the configuration bit ``AssumeUDPEncapsulationContextOnSendRule``
under ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent`` is read with a
plain query (no create, no write). It is 0/absent by default; 1 allows a server
behind NAT, 2 allows client and server behind NAT. The value is reported, never
changed, because changing it needs administrator rights and a reboot.

This script does not dial. Nothing here proves a handshake, a route or traffic.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

_CHANNEL = 'Application'
_SOURCE = 'RasClient'
# Fixed ids only; 20222 attempt, 20227 failure. Everything else is `other`.
_DIAL = 20222
_FAILED = 20227
# RasClient stages: 20221 start, 20223/20224 link up, 20226 terminated.
_START = 20221
_LINK = 20223
_LINK_USER = 20224
_ENDED = 20226
_STAGES = (_START, _DIAL, _LINK, _LINK_USER, _ENDED, _FAILED, 20220)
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
    811: 'pre-shared key mismatch (ERROR_VPN_BAD_PSK) between client and server',
    812: 'server policy rejects the configured authentication method',
    13801: 'IPsec authentication failure (PSK mismatch)',
}
_MAX_RECORDS = 2000
_MAX_PAYLOAD = 8 << 20
# Only the correlation GUID and the local connection (phone book entry) name are
# ever printed by --labels: the entries the client and `rasdial` must agree on.
_CORR = re.compile(r'\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-'
                   r'[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\Z')
_NAME = re.compile(r'[A-Za-z0-9 ._()#-]{1,64}\Z')
_LABELED = frozenset(('coid', 'connectionname'))
_TIME = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}')
_CLOCK = re.compile(r'\d{2}:\d{2}:\d{2}Z')


class _LogError(OSError):
    """Read failure with an optional exit/error code for the fixed log line."""

    def __init__(self, message, win32=None):
        super().__init__(message)
        self.win32 = win32


def summarize_record(event_id, level, strings):
    """Return a fixed-shape summary of one RasClient record, secrets dropped."""
    if type(event_id) is not int or type(level) is not int or type(strings) is not tuple:
        raise ValueError('invalid event record')
    level_name = _LEVELS.get(level, 'other')
    code = None
    if event_id in (_FAILED, _ENDED) and strings and type(strings[-1]) is str:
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
    elif event_id == _START:
        kind = 'dial-start'
    elif event_id == _LINK:
        kind = 'link-established'
    elif event_id == _LINK_USER:
        kind = 'link-established-user'
    elif event_id == _ENDED:
        kind = 'terminated' if code is not None else 'terminated-unparsed'
    elif event_id == 20220:
        kind = 'establishment-error'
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


def _local(tag):
    if type(tag) is not str or not tag:
        raise ValueError('invalid tag')
    return tag.rsplit('}', 1)[-1]


def _clean(text):
    return ''.join(' ' if not ch.isprintable() else ch for ch in text).strip()


def parse_query_xml(payload, limit=_MAX_RECORDS):
    """Parse wevtutil `/f:xml` output into (event id, level, strings) tuples.

    Only System/EventID, System/Level and the EventData string values are kept.
    Events of other ids are dropped; at most `limit` records are returned.
    """
    if type(payload) is not bytes or type(limit) is not int or not 0 < limit <= _MAX_RECORDS:
        raise ValueError('invalid payload')
    import xml.etree.ElementTree as ET
    text = payload.lstrip(b'\xef\xbb\xbf').strip()
    # wevtutil may print an XML declaration before the first element; the
    # declaration is only legal at the very start of a document.
    while text.startswith(b'<?xml'):
        end = text.find(b'?>')
        if end < 0:
            raise ValueError('payload is not XML')
        text = text[end + 2:].lstrip()
    if not text:
        return ()
    if len(text) > _MAX_PAYLOAD:
        raise ValueError('payload too large')
    try:
        root = ET.fromstring(b'<Events>' + text + b'</Events>')
    except ET.ParseError:
        raise ValueError('payload is not XML') from None
    records = []
    for event in root:
        if _local(event.tag) != 'Event':
            continue
        event_id = level = 0
        strings = ()
        for section in event:
            name = _local(section.tag)
            if name == 'System':
                for field in section:
                    field_name = _local(field.tag)
                    value = (field.text or '').strip()
                    if not value.isdigit() or len(value) > 10:
                        continue
                    if field_name == 'EventID':
                        event_id = int(value, 10)
                    elif field_name == 'Level':
                        level = int(value, 10)
            elif name == 'EventData':
                strings = tuple(_clean(item.text or '') for item in section
                                if _local(item.tag) == 'Data')[:8]
        if event_id not in _STAGES:
            continue
        records.append((event_id, level, strings))
        if len(records) >= limit:
            break
    return tuple(records)


def parse_labeled_events(payload, limit=_MAX_RECORDS):
    """Return (event id, level, corr id, connection name, code, time) tuples.

    Only labelled ``EventData`` values are used, so a different message layout
    can never be mistaken for a name. Unlabelled records yield empty strings.
    """
    if type(payload) is not bytes or type(limit) is not int or not 0 < limit <= _MAX_RECORDS:
        raise ValueError('invalid payload')
    import xml.etree.ElementTree as ET
    text = payload.lstrip(b'\xef\xbb\xbf').strip()
    while text.startswith(b'<?xml'):
        end = text.find(b'?>')
        if end < 0:
            raise ValueError('payload is not XML')
        text = text[end + 2:].lstrip()
    if not text:
        return ()
    if len(text) > _MAX_PAYLOAD:
        raise ValueError('payload too large')
    try:
        root = ET.fromstring(b'<Events>' + text + b'</Events>')
    except ET.ParseError:
        raise ValueError('payload is not XML') from None
    records = []
    for event in root:
        if _local(event.tag) != 'Event':
            continue
        event_id = level = 0
        corr = name = stamp = ''
        values = []
        for section in event:
            section_name = _local(section.tag)
            if section_name == 'System':
                for field in section:
                    if _local(field.tag) == 'TimeCreated':
                        raw = field.get('SystemTime')
                        if type(raw) is str and _TIME.match(raw):
                            stamp = raw[11:19] + 'Z'
                    field_name = _local(field.tag)
                    value = (field.text or '').strip()
                    if not value.isdigit() or len(value) > 10:
                        continue
                    if field_name == 'EventID':
                        event_id = int(value, 10)
                    elif field_name == 'Level':
                        level = int(value, 10)
            elif section_name == 'EventData':
                for item in section:
                    value = _clean(item.text or '')
                    values.append(value)
                    label = item.get('Name')
                    if type(label) is not str:
                        continue
                    label = label.lower()
                    if label not in _LABELED:
                        continue
                    if label == 'coid' and _CORR.match(value):
                        corr = value
                    elif label == 'connectionname' and _NAME.match(value):
                        name = value
        if event_id not in _STAGES:
            continue
        code = ''
        if event_id in (_FAILED, _ENDED) and values and values[-1].strip().isdigit():
            code = values[-1].strip()
        records.append((event_id, level, corr, name, code, stamp))
        if len(records) >= limit:
            break
    return tuple(records)


def format_attempt(item):
    """One fixed-shape line per record: id, optional code, optional name/GUID."""
    if type(item) is not tuple or len(item) != 6 or type(item[0]) is not int:
        raise ValueError('invalid attempt')
    event_id, _level, corr, name, code, stamp = item
    if code and not code.isdigit():
        raise ValueError('invalid code')
    if name and not _NAME.match(name):
        raise ValueError('invalid name')
    if corr and not _CORR.match(corr):
        raise ValueError('invalid correlation id')
    if stamp and not _CLOCK.match(stamp):
        raise ValueError('invalid time')
    parts = [f'id={event_id}']
    if code:
        parts.append(f'code={code}')
    if name:
        parts.append(f'connection="{name}"')
    if corr:
        parts.append(f'corr={corr}')
    if stamp:
        parts.append(f'at={stamp}')
    return ' '.join(parts)


def summarize_entry_names(names, limit=16):
    """Filter local RAS entry names to a fixed safe shape; never return raws."""
    if type(names) not in (list, tuple) or len(names) > 256:
        raise ValueError('invalid entry list')
    if type(limit) is not int or not 0 < limit <= 64:
        raise ValueError('invalid limit')
    names = [name for name in names if type(name) is str and _NAME.match(name)]
    return tuple(sorted(names)[:limit])


def parse_id_counts(payload, limit=_MAX_RECORDS):
    """Count event ids only; used for IPsec providers where ids are the signal."""
    if type(payload) is not bytes or type(limit) is not int or not 0 < limit <= _MAX_RECORDS:
        raise ValueError('invalid payload')
    import xml.etree.ElementTree as ET
    text = payload.lstrip(b'\xef\xbb\xbf').strip()
    while text.startswith(b'<?xml'):
        end = text.find(b'?>')
        if end < 0:
            raise ValueError('payload is not XML')
        text = text[end + 2:].lstrip()
    if not text:
        return ()
    if len(text) > _MAX_PAYLOAD:
        raise ValueError('payload too large')
    try:
        root = ET.fromstring(b'<Events>' + text + b'</Events>')
    except ET.ParseError:
        raise ValueError('payload is not XML') from None
    counts = {}
    for event in root:
        if _local(event.tag) != 'Event':
            continue
        for section in event:
            if _local(section.tag) != 'System':
                continue
            for field in section:
                if _local(field.tag) != 'EventID':
                    continue
                value = (field.text or '').strip()
                if value.isdigit() and len(value) <= 10:
                    key = int(value, 10)
                    counts[key] = counts.get(key, 0) + 1
    return tuple((key, counts[key]) for key in sorted(counts))


def _run_wevtutil(args, max_bytes=_MAX_PAYLOAD):
    """Run wevtutil without a shell; stdout is bounded and never printed."""
    completed = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=60, check=False)
    if completed.returncode != 0:
        raise _LogError('event log query failed', completed.returncode)
    if not isinstance(completed.stdout, bytes):
        raise _LogError('event log output unusable')
    if len(completed.stdout) > max_bytes:
        raise _LogError('event log output too large')
    return completed.stdout


def _query_events(run, limit, labeled=False):
    """Ask wevtutil for recent RasClient records; only stdout is interpreted."""
    if type(limit) is not int or not 0 < limit <= _MAX_RECORDS:
        raise ValueError('invalid record limit')
    query = "*[System[Provider[@Name='" + _SOURCE + "']]]"
    result = run(['wevtutil', 'qe', _CHANNEL, '/q:' + query, '/rd:true',
                  '/c:' + str(limit), '/f:xml'], _MAX_PAYLOAD)
    return parse_labeled_events(result, limit) if labeled else parse_query_xml(result, limit)


def _user_ras_entries(read=None):
    """List the calling user's RAS entries read-only (RasEnumEntriesW, no dial).

    The service dials its own SYSTEM-scoped phone book, so this list shows
    only profiles a user or `rasdial` can use - not what the service sees.
    """
    if read is None:
        import ctypes as c
        from ctypes import wintypes as w
        ras = c.WinDLL('rasapi32')

        class Entry(c.Structure):
            # RASENTRYNAMEW: dwSize, szEntryName[257], dwFlags, szPhonebookPath[261]
            _fields_ = [('size', w.DWORD), ('name', c.c_wchar * 257), ('flags', w.DWORD),
                        ('phonebook', c.c_wchar * 261)]

        def read():
            count = w.DWORD(0)
            size = w.DWORD(0)
            ras.RasEnumEntriesW(None, None, None, c.byref(size), c.byref(count))
            capacity = max(int(size.value) // c.sizeof(Entry), 1)
            while capacity <= 64:
                buffer = (Entry * capacity)()
                for index in range(capacity):
                    buffer[index].size = c.sizeof(Entry)
                count = w.DWORD(capacity)
                error = ras.RasEnumEntriesW(None, None, buffer, c.byref(size), c.byref(count))
                if error == 0:
                    return [buffer[index].name for index in range(min(count.value, capacity))]
                if error not in (122, 603):  # ERROR_INSUFFICIENT_BUFFER / INVALID
                    raise OSError(error, 'cannot enumerate RAS entries')
                capacity = max(int(size.value) // c.sizeof(Entry), capacity * 2)
            raise OSError('cannot enumerate RAS entries')
    return summarize_entry_names(read())


def main(argv=None):
    if os.name != 'nt':
        print('::error::HOME L2TP diagnostics require Windows', flush=True)
        return 1
    limit = 200
    raw = list(sys.argv[1:] if argv is None else argv)
    labels = '--labels' in raw
    args = [item for item in raw if item != '--labels']
    if labels and not args:
        limit = 40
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
        records = _query_events(_run_wevtutil, limit, labeled=labels)
    except (OSError, ValueError, AttributeError, NotImplementedError,
            subprocess.SubprocessError) as error:
        code = getattr(error, 'win32', None)
        print(f'::notice::HOME event log query failed; code={code if type(code) is int else "unknown"}',
              flush=True)
        # Reading can require rights or the log can be disabled. Never claim
        # anything about L2TP on this path, and do not fail the job.
        print('::warning::HOME Application event log unreadable; no L2TP conclusion', flush=True)
        return 1
    if labels:
        try:
            entries = _user_ras_entries()
            print('::notice::HOME user RAS entries: '
                  + (', '.join(f'"{name}"' for name in entries) or 'none'), flush=True)
        except (OSError, ValueError, AttributeError):
            print('::notice::HOME user RAS entries unavailable', flush=True)
        # Did IPsec even start? IKE events carry no user data, only ids. Without
        # any IKEEXT activity the failure is before IPsec negotiation.
        try:
            ipsec = parse_id_counts(_run_wevtutil(
                ['wevtutil', 'qe', 'System', '/q:*[System[Provider[@Name="IKEEXT"]]]',
                 '/rd:true', '/c:200', '/f:xml'], _MAX_PAYLOAD))
            text = ','.join(f'id={key}:{count}' for key, count in ipsec) or 'none'
            print(f'::notice::HOME IKEEXT recent ids: {text}', flush=True)
        except (OSError, ValueError, AttributeError, NotImplementedError,
                subprocess.SubprocessError):
            print('::notice::HOME IKEEXT history unavailable', flush=True)
        # Only the local connection name and correlation id are printed; the
        # values are validated so no other field can reach the log.
        shown = 0
        for item in records:
            try:
                line = format_attempt(item)
            except ValueError:
                continue
            print(f'::notice::HOME RasClient attempt: {line}', flush=True)
            shown += 1
            if shown >= 12:
                break
        if not shown:
            print('::warning::HOME RasClient records have no labelled connection names', flush=True)
        print('::warning::Names and codes only; no message text, user or address.', flush=True)
        return 0
    try:
        summary = summarize_events(records)
    except ValueError:
        print('::warning::HOME event records not understood; no L2TP conclusion', flush=True)
        return 1
    text = ','.join(f'{key}:{count}' for key, count in summary) or 'none'
    print(f'::notice::HOME RasClient history: scanned={len(records)}; {text}', flush=True)
    hints = sorted({_HINT[int(key.rsplit('code=', 1)[-1])] for key, _ in summary
                    if key.rsplit('code=', 1)[-1].isdigit()
                    and int(key.rsplit('code=', 1)[-1]) in _HINT})
    for hint in hints:
        print(f'::warning::RasClient history contains code meaning: {hint}', flush=True)
    print('::warning::Event history only; no dial, handshake or traffic was attempted.', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
