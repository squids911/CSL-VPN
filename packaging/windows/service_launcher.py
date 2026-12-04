"""Experimental SCM lifecycle binary. Not included in the installer yet."""
from cslvpn_client.service_host import dispatch

if __name__ == "__main__":
    raise SystemExit(dispatch())
