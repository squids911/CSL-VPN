import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cslvpn_client.service_setup import ServiceSetup, SetupError


class Platform:
    def __init__(self, state=None):
        self.state, self.calls, self.foreign, self.clients = state, [], False, False
    def validate_paths(self, *, before_copy): self.calls.append(('paths', before_copy))
    def legacy_client_running(self): self.calls.append('clients'); return self.clients
    def service_state(self): self.calls.append('query'); return self.state
    def require_owned_service(self):
        self.calls.append('owner')
        if self.foreign: raise PermissionError('foreign service')
    def stop_service(self): self.calls.append('stop'); self.state = 'stopped'
    def create_service(self): self.calls.append('create'); self.state = 'stopped'
    def configure_service(self): self.calls.append('configure')
    def start_service(self): self.calls.append('start'); self.state = 'running'
    def cleanup_tunnels(self): self.calls.append('cleanup')
    def delete_service(self): self.calls.append('delete'); self.state = None


def test_fresh_install_and_uninstall():
    p = Platform(); setup = ServiceSetup(p)
    setup.prepare(); setup.install(); setup.uninstall()
    assert p.state is None
    assert p.calls == [('paths', True), 'clients', 'query', 'clients', ('paths', False),
                       'clients', 'query', 'create', 'start', 'query', 'owner', 'stop', 'cleanup', 'delete']


def test_upgrade_stops_our_service_before_replacing_and_restarts_after():
    p = Platform('running'); setup = ServiceSetup(p)
    setup.prepare()
    assert p.state == 'stopped' and p.calls.index('owner') < p.calls.index('stop')
    setup.install()
    assert p.state == 'running' and 'configure' in p.calls and 'create' not in p.calls


def test_foreign_service_is_never_stopped_or_deleted():
    p = Platform('running'); p.foreign = True; setup = ServiceSetup(p)
    for operation in (setup.prepare, setup.install, setup.uninstall):
        with pytest.raises(PermissionError): operation()
    assert p.state == 'running' and 'stop' not in p.calls and 'delete' not in p.calls


def test_old_client_blocks_install_before_any_service_change():
    p = Platform('running'); p.clients = True; setup = ServiceSetup(p)
    with pytest.raises(SetupError): setup.prepare()
    with pytest.raises(SetupError): setup.install()
    assert p.state == 'running' and 'stop' not in p.calls and 'create' not in p.calls


def test_failed_stop_never_deletes_registration():
    p = Platform('running')
    def failure(): raise OSError('still stopping')
    p.stop_service = failure
    with pytest.raises(OSError): ServiceSetup(p).uninstall()
    assert p.state == 'running' and 'delete' not in p.calls


def test_failed_tunnel_cleanup_prevents_service_removal():
    p = Platform('stopped')
    def failure(): raise OSError('tunnel still active')
    p.cleanup_tunnels = failure
    with pytest.raises(OSError): ServiceSetup(p).uninstall()
    assert p.state == 'stopped' and 'delete' not in p.calls


def test_unsafe_legacy_folder_blocks_before_service_changes_and_is_classified(monkeypatch, tmp_path):
    from cslvpn_client import service_setup_windows as windows
    from cslvpn_client.service_setup import UnsafeLegacyProfile
    platform = object.__new__(windows.WindowsServiceSetup)
    platform.directory = tmp_path / 'Program Files' / 'CSL-VPN'
    platform.service_dir = platform.directory / 'CSL-VPN-Service'
    platform.exe = platform.service_dir / 'CSL-VPN-Service.exe'
    platform.legacy = tmp_path / 'ProgramData' / 'CSL-VPN'
    checked = []
    def exists(path):
        return path in (platform.legacy, platform.legacy / 'client.json')
    def inspect(path, *, directory):
        checked.append(path)
        if path == platform.legacy:
            raise PermissionError('secret path or ACL details')
    monkeypatch.setattr(windows.os.path, 'lexists', exists)
    monkeypatch.setattr(windows, '_safe_object', inspect)
    monkeypatch.setattr(platform, 'legacy_client_running', lambda: pytest.fail('process check must not run'))
    monkeypatch.setattr(platform, 'service_state', lambda: pytest.fail('service must not be touched'))
    with pytest.raises(UnsafeLegacyProfile) as err:
        ServiceSetup(platform).prepare()
    assert str(err.value) == 'legacy profile security check failed'
    assert checked == [platform.legacy]


def test_unsafe_program_files_is_not_misclassified_as_legacy(monkeypatch, tmp_path):
    from cslvpn_client import service_setup_windows as windows
    from cslvpn_client.service_setup import UnsafeLegacyProfile
    platform = object.__new__(windows.WindowsServiceSetup)
    platform.directory = tmp_path / 'programs' / 'CSL-VPN'
    platform.service_dir = platform.directory / 'CSL-VPN-Service'
    platform.exe = platform.service_dir / 'CSL-VPN-Service.exe'
    platform.legacy = tmp_path / 'data' / 'CSL-VPN'
    monkeypatch.setattr(windows.os.path, 'lexists',
                        lambda p: p in (platform.directory, platform.service_dir))
    def unsafe(*args, **kwargs): raise PermissionError('bad install path')
    monkeypatch.setattr(windows, '_safe_object', unsafe)
    with pytest.raises(PermissionError) as err:
        ServiceSetup(platform).prepare()
    assert not isinstance(err.value, UnsafeLegacyProfile)


def test_explicit_clean_install_preserves_legacy_and_uses_only_clean_service_mode():
    p = Platform()
    p.validate_install_paths_only = lambda *, before_copy: p.calls.append(('clean-paths', before_copy))
    p.validate_paths = lambda **kwargs: pytest.fail('clean install inspected legacy path')
    p.create_service = lambda: pytest.fail('clean install registered legacy-reading mode')
    def create_clean():
        p.calls.append('create-clean')
        p.state = 'stopped'
    p.create_clean_service = create_clean
    setup = ServiceSetup(p, clean_profile=True)
    setup.prepare()
    setup.install()
    assert p.state == 'running'
    assert p.calls == [('clean-paths', True), 'clients', 'query', 'clients',
                       ('clean-paths', False), 'clients', 'query', 'create-clean', 'start']


def test_clean_upgrade_still_checks_ownership_and_only_selects_clean_mode():
    p = Platform('running')
    p.validate_install_paths_only = lambda *, before_copy: p.calls.append(('clean-paths', before_copy))
    p.configure_clean_service = lambda: p.calls.append('configure-clean')
    p.configure_service = lambda: pytest.fail('must not configure legacy-reading mode')
    setup = ServiceSetup(p, clean_profile=True)
    setup.prepare(); setup.install()
    assert p.calls.count('owner') == 2 and p.calls.index('owner') < p.calls.index('stop')
    assert 'configure-clean' in p.calls and p.state == 'running'
    p = Platform('running'); p.foreign = True
    p.validate_install_paths_only = lambda **kwargs: None
    with pytest.raises(PermissionError): ServiceSetup(p, clean_profile=True).prepare()
    assert 'stop' not in p.calls


def test_clean_install_keeps_program_files_guard_and_never_inspects_legacy(monkeypatch, tmp_path):
    from cslvpn_client import service_setup_windows as windows
    platform = object.__new__(windows.WindowsServiceSetup)
    platform.directory = tmp_path / 'programs' / 'CSL-VPN'
    platform.service_dir = platform.directory / 'CSL-VPN-Service'
    platform.exe = platform.service_dir / 'CSL-VPN-Service.exe'
    platform.legacy = tmp_path / 'data' / 'CSL-VPN'
    monkeypatch.setattr(windows.os.path, 'lexists', lambda p: True)
    visited = []
    def unsafe(path, *, directory):
        visited.append(path)
        raise PermissionError('bad install path')
    monkeypatch.setattr(windows, '_safe_object', unsafe)
    with pytest.raises(PermissionError): platform.validate_install_paths_only(before_copy=True)
    assert visited == [platform.directory]


def test_clean_service_initial_state_never_reads_legacy(monkeypatch):
    import importlib.util
    from pathlib import Path
    from cslvpn_client.settings import ClientState
    path = Path(__file__).resolve().parents[2] / 'packaging/windows/service_launcher.py'
    import sys
    sys.path.insert(0, str(path.parents[1] / 'client'))
    spec = importlib.util.spec_from_file_location('csl_service_launcher_test', path)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    calls = []
    def managed(_stop, _ready, profile_path, enrollment_path, **kwargs):
        calls.append((profile_path, enrollment_path, kwargs['initial_state']))
    monkeypatch.setattr(launcher, 'managed_core_worker', managed)
    monkeypatch.setattr(launcher, 'load_client_state', lambda: pytest.fail('legacy profile read'))
    launcher.experimental_clean_profile_worker(None, None)
    from cslvpn_client.service_profile import CLEAN_PROFILE_REG_PATH
    from cslvpn_client.service_enrollment import CLEAN_JOURNAL_PATH
    assert calls == [(CLEAN_PROFILE_REG_PATH, CLEAN_JOURNAL_PATH, ClientState)]
    assert calls[0][2]().networks == {}

class TestSetupHints:
    """Setup.exe показывает причину отказа — таблица подсказок должна её знать."""

    def test_known_failures_have_hints(self):
        from cslvpn_client.service_setup import explain

        cases = {
            "close all running CSL-VPN clients first": "закрыт ли наш клиент",
            "service startup failed": "журнал службы",
            "service startup timed out": "90 с",
            "required installation file missing": "CSL-VPN-Service.exe",
            "unsafe setup path": "Program Files",
            "not owned by this installation": "другой установкой",
            "incorrect service executable": "не установленный файл службы",
        }
        for message, expected in cases.items():
            hint = explain(message)
            assert expected in hint, (message, hint)

    def test_unknown_failure_has_no_hint(self):
        from cslvpn_client.service_setup import explain

        assert explain("нечто совершенно неведомое") == ""


class TestStartupStages:
    """Старт службы должен называть стадию отказа: по ней Setup.exe показывает причину."""

    def test_stage_error_carries_stage_and_message(self):
        from cslvpn_client.service_runtime import StartupStageError, startup_stage_error

        error = startup_stage_error(ValueError("нет доступа к ключу"))
        assert isinstance(error, StartupStageError)
        assert "ValueError" in str(error)
        assert "нет доступа к ключу" in str(error)

    def test_stage_error_does_not_leak_long_text(self):
        from cslvpn_client.service_runtime import startup_stage_error

        error = startup_stage_error(RuntimeError("x" * 5000))
        assert len(str(error)) < 400

    def test_stage_error_is_idempotent(self):
        from cslvpn_client.service_runtime import StartupStageError, startup_stage_error

        original = StartupStageError("profile-key", "registry denied")
        assert startup_stage_error(original) is original

    def test_stage_name_is_preserved_from_attribute(self):
        from cslvpn_client.service_runtime import StartupStageError, startup_stage_error

        class Denied(PermissionError):
            csl_stage = "lease"

        error = startup_stage_error(Denied("muted"))
        assert error.stage == "lease"


class TestServiceLauncherStages:
    """service_launcher пишет стадии старта в журнал установки."""

    def test_stage_logs_begin_and_ok(self, tmp_path, monkeypatch):
        import importlib.util
        from pathlib import Path

        monkeypatch.setenv("CSLVPN_SETUP_LOG_DIR", str(tmp_path))
        spec = importlib.util.spec_from_file_location(
            "cslvpn_service_launcher",
            Path(__file__).resolve().parents[2] / "packaging" / "windows" / "service_launcher.py")
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)

        assert launcher._stage("lease", lambda: 42) == 42
        log = (tmp_path / "CSL-VPN" / "setup.log").read_text(encoding="utf-8")
        assert "stage=lease begin" in log
        assert "stage=lease ok" in log

    def test_stage_failure_names_stage(self, tmp_path, monkeypatch):
        import importlib.util
        from pathlib import Path

        import pytest

        monkeypatch.setenv("CSLVPN_SETUP_LOG_DIR", str(tmp_path))
        spec = importlib.util.spec_from_file_location(
            "cslvpn_service_launcher",
            Path(__file__).resolve().parents[2] / "packaging" / "windows" / "service_launcher.py")
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)

        def boom():
            raise OSError(5, "access denied")

        with pytest.raises(OSError) as info:
            launcher._stage("profile-key", boom)
        # Тип исключения сохраняется, стадия видна в атрибуте и в журнале.
        assert info.value.csl_stage == "profile-key"
        log = (tmp_path / "CSL-VPN" / "setup.log").read_text(encoding="utf-8")
        assert "stage=profile-key error=" in log


def test_setup_log_path_is_not_windows_shaped_off_windows(tmp_path, monkeypatch):
    """Вне Windows журнал не должен появляться по пути «C:\\ProgramData»."""
    import importlib.util
    import sys
    from pathlib import Path

    monkeypatch.setenv("CSLVPN_SETUP_LOG_DIR", str(tmp_path))
    spec = importlib.util.spec_from_file_location(
        "cslvpn_service_launcher_log",
        Path(__file__).resolve().parents[2] / "packaging" / "windows" / "service_launcher.py")
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    path = launcher._setup_log_path()
    if not sys.platform.startswith("win"):
        assert "C:\\ProgramData" not in path
        assert str(tmp_path) in path
