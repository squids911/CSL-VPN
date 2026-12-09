"""Exercise only the installer's option parsing; never execute installation."""
import os
from pathlib import Path
import subprocess

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / 'scripts' / 'install-server.sh'
MARKER = '[[ $EUID -eq 0 ]] || die "запустите от root (sudo)"'
# SoftEther удалён из продукта: и переменной WITH_SOFTETHER, и флага --no-softether
# в разборе больше нет (флаг принимается как no-op ради старых скриптов).
FIELDS = ('DOMAIN', 'EMAIL', 'BRANCH', 'REPO', 'REPO_EXPLICIT', 'GIT_SSH_KEY',
          'WITH_CERTBOT', 'WITH_GIT', 'REFETCH', 'CODE_READY')


def parse(args=(), env=None):
    text = SCRIPT.read_text(encoding='utf-8')
    assert text.count(MARKER) == 1
    # Cut before root check and any apt/git/service/filesystem installation.
    prefix = text.split(MARKER, 1)[0]
    probe = prefix + '\nprintf "%s\\0" ' + ' '.join(f'"${{{name}}}"' for name in FIELDS) + '\n'
    clean = {k: v for k, v in os.environ.items() if not k.startswith('CSLVPN_') and k != 'GIT_SSH_COMMAND'}
    clean.update(env or {})
    result = subprocess.run(['bash', '-s', '--', *args], input=probe.encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean, timeout=10)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    values = result.stdout.decode().split('\0')
    assert len(values) == len(FIELDS) + 1 and values[-1] == ''
    return dict(zip(FIELDS, values))


def test_defaults_do_not_depend_on_deleted_branch():
    result = parse()
    assert result['BRANCH'] == 'main'
    assert result['REPO'] == 'https://github.com/squids911/CSL-VPN.git'
    assert result['REPO_EXPLICIT'] == '0'
    assert (result['WITH_CERTBOT'], result['WITH_GIT']) == ('1', '1')


def test_cli_overrides_environment_and_preserves_all_flags(tmp_path):
    key = tmp_path / 'fake-key'; key.write_text('fixture')
    env = {'CSLVPN_BRANCH': 'from-env', 'CSLVPN_REPO': 'ssh://env/repo',
           'CSLVPN_GIT_SSH_KEY': '/nonexistent-env-key', 'CSLVPN_CERTBOT': '1',
           'CSLVPN_GIT': '1', 'CSLVPN_REFETCH': '0'}
    result = parse(['--branch', 'custom', '--repo', 'ssh://cli/repo', '--ssh-key', str(key),
                    '--domain', 'example.test', '--email', 'admin@example.test',
                    '--no-certbot', '--no-softether', '--no-git', '--refetch', '--code-ready'], env)
    assert result == dict(DOMAIN='example.test', EMAIL='admin@example.test', BRANCH='custom',
                          REPO='ssh://cli/repo', REPO_EXPLICIT='1', GIT_SSH_KEY=str(key),
                          WITH_CERTBOT='0', WITH_GIT='0', REFETCH='1', CODE_READY='1')


def test_environment_defaults_and_existing_origin_semantics():
    result = parse(env={'CSLVPN_BRANCH': 'custom-env', 'CSLVPN_REPO': 'ssh://env/repo',
                        'CSLVPN_CERTBOT': '0', 'CSLVPN_GIT': '0', 'CSLVPN_REFETCH': '1'})
    assert result['BRANCH'] == 'custom-env' and result['REPO_EXPLICIT'] == '1'
    assert result['REPO'] == 'ssh://env/repo'
    assert (result['WITH_CERTBOT'], result['WITH_GIT'], result['REFETCH']) == ('0', '0', '1')


def test_installer_has_no_softether_or_l2tp_dependencies():
    # Комментарии не считаем: в шапке осталось историческое упоминание удалённых пакетов.
    text = '\n'.join(line for line in SCRIPT.read_text(encoding='utf-8').splitlines()
                     if not line.lstrip().startswith('#'))
    for needle in ('vpnserver', 'vpncmd', 'strongswan', 'xl2tpd', 'CSLVPN_L2TP',
                   'CSLVPN_SE_', 'CSLVPN_SOFTETHER', 'WITH_SOFTETHER', 'tap_csl'):
        assert needle not in text, needle
    # старый флаг остаётся no-op, чтобы прежние вызовы не падали
    assert '--no-softether' in text


def test_invalid_key_is_rejected_before_installation():
    with pytest.raises(AssertionError):
        parse(['--ssh-key', '/nonexistent-test-key'])


def test_upgrade_does_not_override_panel_security_settings():
    text = SCRIPT.read_text(encoding='utf-8')
    section = text.split('# ---------------------------------------------------------------- TLS', 1)[1].split('# ---------------------------------------------------------------- firewall', 1)[0]
    # Updating existing installations must not silently weaken configured policy.
    assert 'sed -i' not in section
    assert 'CSLVPN_COOKIE_SECURE=auto' not in section
    assert 'CSLVPN_TRUSTED_HOSTS=*' not in section
    assert 'CSLVPN_COOKIE_SECURE=1' in text
