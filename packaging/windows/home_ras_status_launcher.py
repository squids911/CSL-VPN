"""Standalone status-only HOME SCM probe; never included in Setup.

No RAS, secrets, production profiles or registries are used. Running a LocalSystem
service from a user-writable checkout or Python installation is unsafe. There is
no registration/install helper until binary provenance and protected paths have
been reviewed. This is NOT the future RAS dial service.
"""
import sys

from cslvpn_client.service_home_ras_host import run_status_service


def main(argv):
    if len(argv) != 1:
        return 2
    try:
        return run_status_service(argv[0])
    except (ValueError, RuntimeError, OSError):
        # Never log arbitrary errors or local configuration.
        return 1


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
