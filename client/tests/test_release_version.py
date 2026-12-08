import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('check_release_version', ROOT / 'scripts/check-release-version.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fixture(root, runtime='0.3.2', project='0.3.2'):
    (root / 'client/cslvpn_client').mkdir(parents=True)
    (root / 'client/cslvpn_client/settings.py').write_text(f'CLIENT_VERSION = {runtime!r}\n')
    (root / 'client/pyproject.toml').write_text(f'[project]\nversion = {project!r}\n')


def test_matching_release_and_runtime(tmp_path):
    fixture(tmp_path)
    module.check('0.3.2', tmp_path)


@pytest.mark.parametrize('version', ['0.3.3', 'v0.3.2', '0.3.2-rc1', '00.3.2', '0.3.2\n', ''])
def test_rejects_mismatched_or_unsafe_release_versions(tmp_path, version):
    fixture(tmp_path)
    with pytest.raises(ValueError):
        module.check(version, tmp_path)


def test_rejects_mismatched_project_and_duplicate_assignment(tmp_path):
    fixture(tmp_path, project='0.3.3')
    with pytest.raises(ValueError):
        module.check('0.3.2', tmp_path)
    (tmp_path / 'client/cslvpn_client/settings.py').write_text("CLIENT_VERSION='0.3.2'\nCLIENT_VERSION='0.3.2'\n")
    with pytest.raises(ValueError):
        module.check('0.3.2', tmp_path)
