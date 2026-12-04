"""Integration check of native network calls on a real Windows runner."""
import ctypes as c
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client import windows_network as wn  # noqa: E402

assert os.name == "nt"
assert c.sizeof(wn.MibIfRow2) == 1352
assert wn.MibIfRow2.in_octets.offset == 1208
assert wn.MibIfRow2.out_octets.offset == 1280

class Table(c.Structure):
    _fields_ = [("count", wn.U32), ("first", wn.MibIfRow2)]

api = wn._iphelper()
get_table = api.GetIfTable2
get_table.argtypes = [c.POINTER(c.c_void_p)]
get_table.restype = wn.U32
free_table = api.FreeMibTable
free_table.argtypes = [c.c_void_p]
free_table.restype = None
ptr = c.c_void_p()
assert get_table(c.byref(ptr)) == 0 and ptr.value
try:
    table = c.cast(ptr, c.POINTER(Table)).contents
    assert table.count > 0
    row = table.first
    alias = row.alias
    rx, tx = row.in_octets, row.out_octets
finally:
    free_table(ptr)

# The operations below must not use a subprocess, even when there is an error.
def no_spawn(*args, **kwargs):
    raise AssertionError("Windows polling unexpectedly spawned a process")
subprocess.run = no_spawn
assert wn.adapter_luid(alias) is not None
stats = wn.adapter_stats(alias)
assert stats["rx"] >= rx and stats["tx"] >= tx, (alias, stats, rx, tx)
assert wn.adapter_luid("CSL-nonexistent-adapter-0123456789") is None
assert wn.ras_connected("CSL-nonexistent-RAS-0123456789") is False
assert wn.service_exists("EventLog")
assert not wn.service_exists("CSL-nonexistent-service-0123456789")
assert wn.icmp_ping("127.0.0.1") is not None
print("Windows IP Helper / RAS / ICMP checks passed")
