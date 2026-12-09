"""Candidate staging tests; all files are synthetic, no installers executed."""
import hashlib
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('stage_release_artifacts', ROOT / 'scripts/stage-release-artifacts.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

NAMES = ('CSL-VPN-Setup-0.3.3.exe', 'CSL-VPN.exe', 'cslvpn-client_0.3.3_amd64.deb',
         'cslvpn-client-0.3.3-1.noarch.rpm')


def input_files(root):
    for i, name in enumerate(NAMES):
        parent = root / ('group' + str(i)) / 'dist'
        parent.mkdir(parents=True)
        (parent / name).write_bytes(('synthetic:' + name).encode())


def test_stages_nested_artifacts_once_with_correct_checksums(tmp_path):
    source = tmp_path / 'download'; input_files(source)
    output = tmp_path / 'candidate'
    module.stage('0.3.3', source, output)
    assert {x.name for x in output.iterdir()} == set(NAMES) | {'SHA256SUMS.txt'}
    for line in (output / 'SHA256SUMS.txt').read_text().splitlines():
        digest, name = line.split('  ')
        assert digest == hashlib.sha256((output / name).read_bytes()).hexdigest()


@pytest.mark.parametrize('variant', ['missing', 'extra', 'duplicate', 'empty', 'symlink', 'wrong-version'])
def test_rejects_incomplete_or_ambiguous_artifacts(tmp_path, variant):
    source = tmp_path / 'download'; input_files(source)
    files = list(source.rglob('*.exe'))
    if variant == 'missing': files[0].unlink()
    elif variant == 'extra': (source / 'unexpected.exe').write_bytes(b'x')
    elif variant == 'duplicate': (source / files[0].name).write_bytes(b'x')
    elif variant == 'empty': files[0].write_bytes(b'')
    elif variant == 'symlink': (source / 'link').symlink_to(files[0])
    elif variant == 'wrong-version': files[0].rename(files[0].with_name('other-0.3.4.exe'))
    output = tmp_path / 'candidate'
    with pytest.raises(ValueError): module.stage('0.3.3', source, output)
    assert not output.exists()


def test_existing_output_and_malformed_version_are_not_touched(tmp_path):
    source = tmp_path / 'download'; input_files(source)
    output = tmp_path / 'candidate'; output.mkdir(); (output / 'keep').write_text('x')
    with pytest.raises(ValueError): module.stage('0.3.3', source, output)
    assert (output / 'keep').read_text() == 'x'
    with pytest.raises(ValueError): module.stage('../bad', source, tmp_path / 'another')
