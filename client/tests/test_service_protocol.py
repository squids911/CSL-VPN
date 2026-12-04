"""Protocol parsing stays deterministic, bounded and incapable of arbitrary RPC."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cslvpn_client.service_protocol import MAX_MESSAGE, response_for


def invoke(payload):
    return json.loads(response_for(payload))


def test_status_only():
    result = invoke(b'{"version":1,"method":"status"}')
    assert result == {"ok": True, "version": 1, "service": "running", "capabilities": ["status"]}


def test_malformed_and_unrecognised_never_echo_data():
    for bad in (b'', b'\xff', b'{}', b'[]', b'{',
                b'{"version":1,"method":"run","secret":"test-secret"}',
                b'{"version":true,"method":"status"}',
                b'{"version":2,"method":"status"}', b'x' * (MAX_MESSAGE + 1),
                b'[' * 2000 + b']' * 2000):
        result = response_for(bad)
        assert json.loads(result) == {"ok": False, "error": "invalid request"}
        assert b'test-secret' not in result


def test_transport_rejects_non_windows():
    if sys.platform.startswith('win'):
        return
    import pytest
    from cslvpn_client.service_pipe import query_status
    with pytest.raises(RuntimeError, match='Windows'):
        query_status()
