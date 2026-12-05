import io

from cslvpn_client import cli, service_pipe


def test_tunnel_cli_reports_accepted_command_on_legacy_console(monkeypatch):
    calls = []
    monkeypatch.setattr(service_pipe, 'query_status', lambda: {'capabilities': ['set_tunnel_desired']})
    monkeypatch.setattr(service_pipe, 'query_application_snapshot', lambda: {'networks': [], 'truncated': False})
    def send(slug, desired):
        calls.append((slug, desired))
        return {'state': 'disconnecting', 'desired': desired}
    monkeypatch.setattr(service_pipe, 'set_service_tunnel_desired', send)
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding='cp1252', errors='strict', write_through=True)
    monkeypatch.setattr(cli.sys, 'stdout', stream)
    args = cli.build_parser().parse_args(['disconnect', '--network', 'test'])
    assert cli._service_tunnel_command(args) == 0
    assert calls == [('test', False)]
    assert b'test:' in raw.getvalue()
    assert b'handshake' in raw.getvalue()
