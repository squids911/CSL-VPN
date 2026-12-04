"""Experimental SCM lifecycle binary. Not included in the installer yet."""
from cslvpn_client.service_host import dispatch
from cslvpn_client.service_pipe import run_pipe

if __name__ == "__main__":
    raise SystemExit(dispatch(run_pipe))
