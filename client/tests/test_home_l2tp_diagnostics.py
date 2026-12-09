"""Sanitization and aggregation tests; no event log or registry is touched."""
import importlib.util
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_l2tp_diagnostics.py'
spec = importlib.util.spec_from_file_location('home_l2tp_diagnostics', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_failed_dial_reports_only_numeric_code():
    strings = ('{53F1A9EE-0000-0000-0000-000000000000}', 'HOME\\private-user',
               'private-network-name', '789')
    assert mod.summarize_record(20227, 2, strings) == ('dial-failed', 'error', '789')


def test_unknown_and_unparsed_codes_are_not_echoed():
    assert mod.summarize_record(20227, 2, ('x', 'y', 'z', 'private-code')) == \
        ('dial-failed-unparsed', 'error', 'unknown')
    assert mod.summarize_record(20227, 2, ('x', 'y', 'z', '31337')) == \
        ('dial-failed', 'error', 'other')
    assert mod.summarize_record(20222, 4, ('x', 'y', 'z', '4')) == ('dial-attempt', 'information', 'unknown')


def test_other_ids_and_levels_are_mapped_to_fixed_names():
    assert mod.summarize_record(12345, 9, ()) == ('other', 'other', 'unknown')
    assert mod.summarize_record(20221, 4, ()) == ('dial-start', 'information', 'unknown')
    assert mod.summarize_record(20223, 4, ()) == ('link-established', 'information', 'unknown')
    assert mod.summarize_record(20224, 4, ()) == ('link-established-user', 'information', 'unknown')


def test_termination_reason_is_a_separate_stage_from_failure():
    assert mod.summarize_record(20226, 2, ('a', 'b', 'c', '829')) == ('terminated', 'error', '829')
    assert mod.summarize_record(20226, 2, ('a', 'b', 'c')) == ('terminated-unparsed', 'error', 'unknown')


def test_invalid_records_are_rejected():
    for bad in [(None, 2, ()), (20227, '2', ()), (20227, 2, ['a'])]:
        with pytest.raises(ValueError):
            mod.summarize_record(*bad)
    with pytest.raises(ValueError):
        mod.summarize_events([(20227, 2, ())] * (mod._MAX_RECORDS + 1))
    with pytest.raises(ValueError):
        mod.summarize_events('not-a-list')


def test_summary_is_sorted_counts_only():
    summary = mod.summarize_events([
        (20227, 2, ('a', 'b', 'c', '691')),
        (20227, 2, ('a', 'b', 'c', '691')),
        (20222, 4, ('a', 'b', 'c', 'd')),
        (20227, 2, ('a', 'b', 'c', '809')),
    ])
    assert summary == (('dial-attempt/information/code=unknown', 1),
                       ('dial-failed/error/code=691', 2),
                       ('dial-failed/error/code=809', 1))
    assert 'private-user' not in str(summary)


def test_host_bit_values_are_reported_without_writing():
    assert mod.read_host_bit(lambda: 2) == '2'
    assert mod.read_host_bit(lambda: 1) == '1'
    assert mod.read_host_bit(lambda: 0) == '0'
    assert mod.read_host_bit(lambda: None) == 'absent(0)'
    assert mod.read_host_bit(lambda: 7) == 'other'

    def denied():
        raise PermissionError('private-path')
    assert mod.read_host_bit(denied) == 'unavailable'


def test_main_refuses_non_windows_and_bad_arguments(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='posix'))
    assert mod.main([]) == 1
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    assert mod.main(['--limit', '0']) == 2
    assert mod.main(['--limit', '5000']) == 2
    assert mod.main(['--limit', 'x']) == 2
    assert mod.main(['unexpected']) == 2


def test_unreadable_log_never_claims_a_cause(monkeypatch, capsys):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(mod, 'read_host_bit', lambda: 'absent(0)')

    def broken(args, max_bytes=0):
        raise OSError('private-path')
    monkeypatch.setattr(mod, '_run_wevtutil', broken)
    assert mod.main([]) == 1
    out = capsys.readouterr().out
    assert 'no L2TP conclusion' in out and 'private-path' not in out


def test_log_error_keeps_win32_number_only():
    error = mod._LogError('event log unavailable', 5)
    assert error.win32 == 5 and str(error) == 'event log unavailable'
    assert mod._LogError('x').win32 is None


def _xml(rows, extra=''):
    body = ''.join(
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="RasClient"/><EventID Qualifiers="0">{event_id}</EventID>'
        f'<Level>{level}</Level>'
        f'<Computer>private-host</Computer></System>'
        f'<EventData><Data>private-guid</Data><Data>private-user</Data>'
        f'<Data>private-network</Data>'
        + ''.join(f'<Data>{value}</Data>' for value in values) +
        f'</EventData></Event>' for event_id, level, values in rows)
    return ('<?xml version="1.0" encoding="utf-8"?>' + body + extra).encode('utf-8')


def test_xml_parsing_keeps_only_ids_and_strings_of_known_events():
    payload = _xml([(20227, 2, ['789']), (12345, 4, ['1'])])
    assert mod.parse_query_xml(payload) == ((20227, 2, ('private-guid', 'private-user',
                                                       'private-network', '789')),)


def test_xml_parsing_rejects_malformed_oversized_or_empty():
    assert mod.parse_query_xml(b'   ') == ()
    with pytest.raises(ValueError):
        mod.parse_query_xml(b'<Event><System>')
    with pytest.raises(ValueError):
        mod.parse_query_xml(_xml([(20227, 2, ['789'])]), 0)
    with pytest.raises(ValueError):
        mod.parse_query_xml(b'x' * ((8 << 20) + 1))


def test_xml_limit_stops_early():
    payload = _xml([(20227, 2, ['691'])] * 3)
    assert len(mod.parse_query_xml(payload, 2)) == 2


def test_query_uses_fixed_arguments_without_shell():
    seen = {}

    def run(args, max_bytes=0):
        seen['args'] = args
        return _xml([(20227, 2, ['809'])])

    assert mod._query_events(run, 100) == ((20227, 2, ('private-guid', 'private-user',
                                                       'private-network', '809')),)
    assert seen['args'][:2] == ['wevtutil', 'qe']
    assert 'RasClient' in seen['args'][3] and seen['args'][-1] == '/f:xml'


def test_failed_query_reports_fixed_code_only():
    def run(args, max_bytes=0):
        raise mod._LogError('event log query failed', 5)
    with pytest.raises(mod._LogError) as info:
        mod._query_events(run, 10)
    assert info.value.win32 == 5


def _labeled(event_id, level, pairs, unlabeled=('private-user',)):
    data = ''.join(f'<Data Name="{name}">{value}</Data>' for name, value in pairs)
    data += ''.join(f'<Data>{value}</Data>' for value in unlabeled)
    return ('<Event><System><EventID>' + str(event_id) + '</EventID><Level>' + str(level) +
            '</Level><Computer>private-host</Computer></System><EventData>' + data +
            '</EventData></Event>').encode('utf-8')


CORR = '{67908129-6B3F-46BD-A3E9-04B723FDC833}'


def test_labeled_events_keep_only_connection_name_and_correlation():
    payload = _labeled(20227, 2, [('CoId', CORR), ('ConnectionName', 'CSL-VPN test-net')],
                       unlabeled=('private-user', '789'))
    assert mod.parse_labeled_events(payload) == ((20227, 2, CORR, 'CSL-VPN test-net', '789', ''),)
    line = mod.format_attempt(mod.parse_labeled_events(payload)[0])
    assert line == f'id=20227 code=789 connection="CSL-VPN test-net" corr={CORR}'


def test_labeled_events_reject_unsafe_values():
    payload = _labeled(20227, 2, [('CoId', '{bad}'), ('ConnectionName', 'x; rm -rf /')],
                       unlabeled=('789',))
    assert mod.parse_labeled_events(payload) == ((20227, 2, '', '', '789', ''),)
    with pytest.raises(ValueError):
        mod.format_attempt((20227, 2, 'x', 'name', '789', ''))
    with pytest.raises(ValueError):
        mod.format_attempt((20227, 2, '', 'name', 'not-a-code', ''))
    with pytest.raises(ValueError):
        mod.format_attempt((20227, 2, '', 'a\nb', '789', ''))
    with pytest.raises(ValueError):
        mod.format_attempt((20227, 2, '', 'name', '789', 'yesterday'))
    with pytest.raises(ValueError):
        mod.format_attempt(('x',))


def test_labeled_mode_prints_names_but_never_users_or_messages(monkeypatch, capsys):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(mod, 'read_host_bit', lambda: 'absent(0)')
    payload = _labeled(20222, 4, [('CoId', CORR), ('ConnectionName', 'CSL-VPN test-net')])
    monkeypatch.setattr(mod, '_run_wevtutil', lambda args, max_bytes=0: payload)
    assert mod.main(['--labels']) == 0
    out = capsys.readouterr().out
    assert 'CSL-VPN test-net' in out and CORR in out
    assert 'private-user' not in out and 'private-host' not in out


def test_ipsec_ids_are_counted_without_any_other_data():
    payload = _xml([(20227, 2, ['789'])])
    ipsec = (b'<Event><System><Provider Name="IKEEXT"/><EventID>5451</EventID>'
             b'<Computer>private-host</Computer></System></Event>')
    assert mod.parse_id_counts(ipsec) == ((5451, 1),)
    assert mod.parse_id_counts(b'') == ()
    with pytest.raises(ValueError):
        mod.parse_id_counts(b'<Event>')
    with pytest.raises(ValueError):
        mod.parse_id_counts(payload, 0)


def test_entry_names_are_filtered_and_sorted():
    names = ['CSL-VPN test', 'bad\nname', 42, 'A' * 65, 'CSL-VPN net2']
    assert mod.summarize_entry_names(names) == ('CSL-VPN net2', 'CSL-VPN test')
    with pytest.raises(ValueError):
        mod.summarize_entry_names('CSL-VPN test')
    with pytest.raises(ValueError):
        mod.summarize_entry_names(['x'], 0)


def test_user_entries_use_injected_reader_only():
    assert mod._user_ras_entries(lambda: ['CSL-VPN test']) == ('CSL-VPN test',)


def test_time_created_is_reduced_to_utc_seconds():
    payload = ('<Event><System><TimeCreated SystemTime="2026-12-03T04:05:06.789Z"/>'
               '<EventID>20227</EventID><Level>2</Level></System><EventData>'
               '<Data>a</Data><Data>789</Data></EventData></Event>').encode('utf-8')
    item = mod.parse_labeled_events(payload)[0]
    assert item == (20227, 2, '', '', '789', '04:05:06Z')
    assert mod.format_attempt(item) == 'id=20227 code=789 at=04:05:06Z'
