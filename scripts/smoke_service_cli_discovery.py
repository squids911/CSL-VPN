"""CI-only CLI discovery through SCM service; no in-process core/profile."""
import contextlib
import io
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client import cli
from cslvpn_client.settings import ClientState

def forbidden(*_args, **_kwargs):
    raise AssertionError('local core or profile opened')
cli.ClientCore = forbidden
ClientState.load = forbidden
out, err = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
    rc = cli.main(['--json', 'networks'])
assert rc == 0, err.getvalue()
result = json.loads(out.getvalue())
assert len(result) == 1 and result[0]['slug'] == 'office'
assert 'fixture-secret' not in out.getvalue()
print('Service CLI discovers networks through the pipe without a local core: OK')
