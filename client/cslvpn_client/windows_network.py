"""Windows network queries without spawning PowerShell or a console.

IP Helper and RAS are available on Windows 10/Server 2016 and later.
This module is imported on all platforms, but its functions are Windows-only.
"""
from __future__ import annotations

import ctypes as c
import socket
import sys

U32 = c.c_uint32
U64 = c.c_uint64


class GUID(c.Structure):
    _fields_ = [("data1", U32), ("data2", c.c_uint16), ("data3", c.c_uint16),
                ("data4", c.c_ubyte * 8)]


class MibIfRow2(c.Structure):
    _fields_ = [
        ("luid", U64), ("index", U32), ("guid", GUID),
        ("alias", c.c_wchar * 257), ("description", c.c_wchar * 257),
        ("address_length", U32), ("address", c.c_ubyte * 32),
        ("permanent_address", c.c_ubyte * 32),
        ("mtu", U32), ("type", U32), ("tunnel_type", U32), ("media_type", U32),
        ("physical_medium_type", U32), ("access_type", U32), ("direction_type", U32),
        ("flags", c.c_ubyte), ("oper_status", U32), ("admin_status", U32),
        ("media_connect_state", U32), ("network_guid", GUID), ("connection_type", U32),
        *[(name, U64) for name in (
            "transmit_speed", "receive_speed", "in_octets", "in_ucast", "in_nucast",
            "in_discards", "in_errors", "in_unknown", "in_ucast_octets",
            "in_multicast_octets", "in_broadcast_octets", "out_octets", "out_ucast",
            "out_nucast", "out_discards", "out_errors", "out_ucast_octets",
            "out_multicast_octets", "out_broadcast_octets", "out_queue")],
    ]


class RasConn(c.Structure):
    # ras.h uses 4-byte packing even on 64-bit Windows; LUID consists of two DWORDs.
    _pack_ = 4
    _fields_ = [("size", U32), ("handle", c.c_void_p), ("entry", c.c_wchar * 257),
                ("device_type", c.c_wchar * 17), ("device_name", c.c_wchar * 129),
                ("phonebook", c.c_wchar * 260), ("sub_entry", U32), ("guid", GUID),
                ("flags", U32), ("luid_low", U32), ("luid_high", U32),
                ("correlation_guid", GUID)]


def _iphelper():
    return c.WinDLL("iphlpapi", use_last_error=True)


def adapter_luid(name: str) -> int | None:
    api = _iphelper()
    convert = api.ConvertInterfaceAliasToLuid
    convert.argtypes = [c.c_wchar_p, c.POINTER(U64)]
    convert.restype = U32
    luid = U64()
    if convert(name, c.byref(luid)) != 0:
        return None
    return luid.value


def adapter_stats(name: str) -> dict:
    luid = adapter_luid(name)
    if luid is None:
        return {}
    api = _iphelper()
    get_entry = api.GetIfEntry2
    get_entry.argtypes = [c.POINTER(MibIfRow2)]
    get_entry.restype = U32
    row = MibIfRow2()
    row.luid = luid
    if get_entry(c.byref(row)) != 0:
        return {}
    return {"rx": row.in_octets, "tx": row.out_octets}


def ras_connected(name: str) -> bool:
    api = c.WinDLL("rasapi32", use_last_error=True)
    enum = api.RasEnumConnectionsW
    enum.argtypes = [c.POINTER(RasConn), c.POINTER(U32), c.POINTER(U32)]
    enum.restype = U32
    count = U32()
    capacity = 1
    for _ in range(4):
        connections = (RasConn * capacity)()
        connections[0].size = c.sizeof(RasConn)
        size = U32(c.sizeof(connections))
        result = enum(connections, c.byref(size), c.byref(count))
        if result == 0:
            return any(item.entry.casefold() == name.casefold() for item in connections[:count.value])
        if result != 603:  # ERROR_BUFFER_TOO_SMALL
            raise OSError(result, "RasEnumConnectionsW failed")
        capacity = max(capacity + 1, (size.value + c.sizeof(RasConn) - 1) // c.sizeof(RasConn))
    raise OSError("RAS connections changed repeatedly during enumeration")


class IpOptions(c.Structure):
    _fields_ = [("ttl", c.c_ubyte), ("tos", c.c_ubyte), ("flags", c.c_ubyte),
                ("options_size", c.c_ubyte), ("options_data", c.c_void_p)]


class IcmpReply(c.Structure):
    _fields_ = [("address", U32), ("status", U32), ("round_trip", U32),
                ("data_size", c.c_uint16), ("reserved", c.c_uint16),
                ("data", c.c_void_p), ("options", IpOptions)]


def icmp_ping(ip: str, timeout: float = 1.0) -> float | None:
    try:
        address = int.from_bytes(socket.inet_aton(ip), sys.byteorder)
    except OSError:
        return None
    api = _iphelper()
    create = api.IcmpCreateFile
    create.argtypes = []
    create.restype = c.c_void_p
    close = api.IcmpCloseHandle
    close.argtypes = [c.c_void_p]
    close.restype = c.c_int
    send = api.IcmpSendEcho
    send.argtypes = [c.c_void_p, U32, c.c_void_p, c.c_uint16, c.c_void_p,
                     c.c_void_p, U32, U32]
    send.restype = U32
    handle = create()
    if handle == c.c_void_p(-1).value or not handle:
        return None
    try:
        payload = c.create_string_buffer(b"CSL-VPN")
        buffer = c.create_string_buffer(c.sizeof(IcmpReply) + len(payload) + 8)
        count = send(handle, address, payload, len(payload), None, buffer, len(buffer),
                     max(1, int(timeout * 1000)))
        if not count:
            return None
        reply = c.cast(buffer, c.POINTER(IcmpReply)).contents
        return float(reply.round_trip) if reply.status == 0 else None
    finally:
        close(handle)


def service_exists(name: str) -> bool:
    """Проверка SCM без запуска sc.exe; ошибка проверки не означает отсутствие службы."""
    api = c.WinDLL("advapi32", use_last_error=True)
    open_manager = api.OpenSCManagerW
    open_manager.argtypes = [c.c_wchar_p, c.c_wchar_p, U32]
    open_manager.restype = c.c_void_p
    open_service = api.OpenServiceW
    open_service.argtypes = [c.c_void_p, c.c_wchar_p, U32]
    open_service.restype = c.c_void_p
    close = api.CloseServiceHandle
    close.argtypes = [c.c_void_p]
    close.restype = c.c_int
    manager = open_manager(None, None, 0x0001)  # SC_MANAGER_CONNECT
    if not manager:
        raise OSError(c.get_last_error(), "OpenSCManagerW failed")
    try:
        service = open_service(manager, name, 0x0004)  # SERVICE_QUERY_STATUS
        if service:
            close(service)
            return True
        error = c.get_last_error()
        if error == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
            return False
        if error == 1072:  # ERROR_SERVICE_MARKED_FOR_DELETE
            return True
        raise OSError(error, "OpenServiceW failed")
    finally:
        close(manager)
