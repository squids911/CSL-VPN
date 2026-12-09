"""Release preflight tests; no GitHub requests or release writes."""
import importlib.util
import subprocess
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('check_release_target', ROOT / 'scripts/check-release-target.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

COMMIT = 'a' * 40
OTHER = 'b' * 40


def git_result(show_code, target=COMMIT, resolve_code=0):
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        if args[1] == 'show-ref':
            return subprocess.CompletedProcess(args, show_code)
        return subprocess.CompletedProcess(args, resolve_code, stdout=(target + '\n').encode())
    return run, calls


def test_new_tag_is_allowed_and_existing_tag_must_point_to_tested_commit():
    run, calls = git_result(1)
    module.check_tag('v0.3.3', COMMIT, run)
    assert len(calls) == 1
    run, calls = git_result(0)
    module.check_tag('v0.3.3', COMMIT, run)
    assert calls[1][-1] == 'refs/tags/v0.3.3^{commit}'
    run, _ = git_result(0, OTHER)
    with pytest.raises(RuntimeError): module.check_tag('v0.3.3', COMMIT, run)
    run, _ = git_result(2)
    with pytest.raises(RuntimeError): module.check_tag('v0.3.3', COMMIT, run)
    run, _ = git_result(0, resolve_code=128)
    with pytest.raises(RuntimeError): module.check_tag('v0.3.3', COMMIT, run)


@pytest.mark.parametrize('tag', ['v0.3.3\n', '0.3.3', 'v0.3.3-rc', 'v01.0.0', 'v1.2.3/x'])
def test_untrusted_tags_never_reach_git_or_network(tag):
    def forbidden(*args, **kwargs): raise AssertionError('unexpected external operation')
    with pytest.raises(ValueError): module.check_tag(tag, COMMIT, forbidden)
    with pytest.raises(ValueError): module.check_no_release('owner/repo', tag, 'fake', forbidden)


def test_release_must_not_exist_and_lookup_errors_fail_closed():
    def not_found(request, timeout):
        assert request.full_url == 'https://api.github.com/repos/owner/repo/releases/tags/v0.3.3'
        raise urllib.error.HTTPError(request.full_url, 404, '', {}, None)
    module.check_no_release('owner/repo', 'v0.3.3', 'fake', not_found)
    class Response:
        def __enter__(self): return self
        def __exit__(self, *_): return False
    with pytest.raises(RuntimeError, match='already exists'):
        module.check_no_release('owner/repo', 'v0.3.3', 'fake', lambda *_args, **_kwargs: Response())
    def denied(request, timeout): raise urllib.error.HTTPError(request.full_url, 403, '', {}, None)
    with pytest.raises(RuntimeError, match='lookup failed'):
        module.check_no_release('owner/repo', 'v0.3.3', 'fake', denied)
    def offline(*_args, **_kwargs): raise OSError('offline')
    with pytest.raises(RuntimeError, match='lookup failed'):
        module.check_no_release('owner/repo', 'v0.3.3', 'fake', offline)


def test_release_workflow_prepares_draft_at_the_tested_commit():
    workflow = (ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8')
    assert 'draft: true' in workflow and 'draft: false' not in workflow
    assert 'target_commitish: ${{ needs.version.outputs.commit }}' in workflow
    assert 'python scripts/check-release-target.py' in workflow
    assert 'python scripts/check-release-version.py' in workflow
    assert 'python scripts/stage-release-artifacts.py' in workflow
    assert 'release-assets/*' in workflow
    assert 'needs: [version, windows, linux]' in workflow
