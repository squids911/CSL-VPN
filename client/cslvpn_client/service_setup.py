"""Fail-closed orchestration for Windows service installation.

The installer invokes only fixed operations; the platform adapter is responsible
for secure paths, SCM ownership checks and bounded waits. Existing user profile
and enrollment/ownership journals are never deleted by these operations.
"""
from __future__ import annotations


class SetupError(RuntimeError):
    pass


class UnsafeLegacyProfile(SetupError):
    """Legacy folder or profile cannot be trusted for elevated migration."""


class ServiceSetup:
    def __init__(self, platform, *, clean_profile=False):
        if type(clean_profile) is not bool:
            raise ValueError('invalid profile mode')
        self._platform = platform
        self._clean_profile = clean_profile

    def _validate_paths(self, *, before_copy):
        if self._clean_profile:
            self._platform.validate_install_paths_only(before_copy=before_copy)
        else:
            self._platform.validate_paths(before_copy=before_copy)

    def prepare(self):
        # Legacy clients don't take the new core mutex, so they must be absent
        # before SCM stop/migration rather than assuming the mutex suffices.
        self._validate_paths(before_copy=True)
        if self._platform.legacy_client_running():
            raise SetupError('close all running CSL-VPN clients first')
        state = self._platform.service_state()
        if state is not None:
            self._platform.require_owned_service()
            self._platform.stop_service()
        # Recheck after potentially lengthy stop to reduce migration races.
        if self._platform.legacy_client_running():
            raise SetupError('close all running CSL-VPN clients first')

    def install(self):
        self._validate_paths(before_copy=False)
        if self._platform.legacy_client_running():
            raise SetupError('close all running CSL-VPN clients first')
        state = self._platform.service_state()
        if state is None:
            if self._clean_profile:
                self._platform.create_clean_service()
            else:
                self._platform.create_service()
        else:
            self._platform.require_owned_service()
            if state != 'stopped':
                raise SetupError('existing service was not stopped')
            if self._clean_profile:
                self._platform.configure_clean_service()
            else:
                self._platform.configure_service()
        # Never claim success until SCM reports the process running.
        self._platform.start_service()

    def uninstall(self):
        state = self._platform.service_state()
        if state is not None:
            self._platform.require_owned_service()
            self._platform.stop_service()
        # An earlier crash may have left a journalled tunnel even when SCM
        # currently reports STOPPED (or the CSL service is absent).
        self._platform.cleanup_tunnels()
        if state is not None:
            self._platform.delete_service()
