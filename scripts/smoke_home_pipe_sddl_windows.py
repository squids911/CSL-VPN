"""Validate the HOME pipe descriptor with real Windows APIs, without a pipe.

Constructs and inspects an in-memory descriptor only. Does not prove the ACL
of a SYSTEM-created pipe or the OS token of an actual caller.
"""
from __future__ import annotations

import ctypes as c
import os
import sys
from ctypes import wintypes as w
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import PIPE_SDDL_HOME_CONTROL
from cslvpn_client.service_setup_windows import _AclSize, _AceHeader


def inspect_descriptor():
    a = c.WinDLL('advapi32', use_last_error=True)
    k = c.WinDLL('kernel32', use_last_error=True)
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
    a.GetSecurityDescriptorOwner.argtypes = [c.c_void_p, c.POINTER(c.c_void_p), c.POINTER(w.BOOL)]
    a.GetSecurityDescriptorOwner.restype = w.BOOL
    a.GetSecurityDescriptorDacl.argtypes = [c.c_void_p, c.POINTER(w.BOOL), c.POINTER(c.c_void_p), c.POINTER(w.BOOL)]
    a.GetSecurityDescriptorDacl.restype = w.BOOL
    a.GetSecurityDescriptorSacl.argtypes = [c.c_void_p, c.POINTER(w.BOOL), c.POINTER(c.c_void_p), c.POINTER(w.BOOL)]
    a.GetSecurityDescriptorSacl.restype = w.BOOL
    a.GetSecurityDescriptorControl.argtypes = [c.c_void_p, c.POINTER(w.WORD), c.POINTER(w.DWORD)]
    a.GetSecurityDescriptorControl.restype = w.BOOL
    a.GetAclInformation.argtypes = [c.c_void_p, c.c_void_p, w.DWORD, w.DWORD]
    a.GetAclInformation.restype = w.BOOL
    a.GetAce.argtypes = [c.c_void_p, w.DWORD, c.POINTER(c.c_void_p)]
    a.GetAce.restype = w.BOOL
    a.IsValidSid.argtypes = [c.c_void_p]
    a.IsValidSid.restype = w.BOOL
    a.GetLengthSid.argtypes = [c.c_void_p]
    a.GetLengthSid.restype = w.DWORD
    a.ConvertSidToStringSidW.argtypes = [c.c_void_p, c.POINTER(w.LPWSTR)]
    a.ConvertSidToStringSidW.restype = w.BOOL
    k.LocalFree.argtypes = [c.c_void_p]
    k.LocalFree.restype = c.c_void_p

    def sid_text(ptr):
        if not ptr or not a.IsValidSid(ptr): raise ValueError('invalid SID')
        text = w.LPWSTR()
        if not a.ConvertSidToStringSidW(ptr, c.byref(text)): raise OSError('cannot decode SID')
        try: return text.value
        finally: k.LocalFree(c.cast(text, c.c_void_p))

    def entries(acl):
        size = _AclSize()
        if not acl or not a.GetAclInformation(acl, c.byref(size), c.sizeof(size), 2):
            raise OSError('cannot inspect ACL')
        if size.count > 8: raise ValueError('unexpected ACL size')
        result = []
        for index in range(size.count):
            ptr = c.c_void_p()
            if not a.GetAce(acl, index, c.byref(ptr)): raise OSError('cannot inspect ACE')
            header = c.cast(ptr, c.POINTER(_AceHeader)).contents
            if header.size < 16: raise ValueError('invalid ACE')
            sid = c.c_void_p(ptr.value + 8)
            if not a.IsValidSid(sid) or 8 + a.GetLengthSid(sid) > header.size:
                raise ValueError('invalid ACE SID')
            result.append((header.type, header.flags, c.c_uint32.from_address(ptr.value + 4).value, sid_text(sid)))
        return result

    descriptor = c.c_void_p()
    if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(PIPE_SDDL_HOME_CONTROL, 1, c.byref(descriptor), None):
        raise OSError('cannot parse HOME pipe descriptor')
    try:
        owner, dacl, sacl = c.c_void_p(), c.c_void_p(), c.c_void_p()
        present, defaulted = w.BOOL(), w.BOOL()
        if not a.GetSecurityDescriptorOwner(descriptor, c.byref(owner), c.byref(defaulted)):
            raise OSError('cannot inspect descriptor owner')
        if sid_text(owner) != 'S-1-5-18': raise ValueError('owner is not SYSTEM')
        if not a.GetSecurityDescriptorDacl(descriptor, c.byref(present), c.byref(dacl), c.byref(defaulted)) or not present:
            raise ValueError('missing DACL')
        if sorted(entries(dacl)) != sorted([(0, 0, 0x10000000, 'S-1-5-18'),
                                             (0, 0, 0x10000000, 'S-1-5-32-544')]):
            raise ValueError('unexpected DACL')
        if not a.GetSecurityDescriptorSacl(descriptor, c.byref(present), c.byref(sacl), c.byref(defaulted)) or not present:
            raise ValueError('missing integrity label')
        if entries(sacl) != [(0x11, 0, 1, 'S-1-16-12288')]:
            raise ValueError('unexpected integrity label')
        control, revision = w.WORD(), w.DWORD()
        if not a.GetSecurityDescriptorControl(descriptor, c.byref(control), c.byref(revision)) or not control.value & 0x1000:
            raise ValueError('DACL is not protected')
    finally:
        k.LocalFree(descriptor)


def main():
    if os.name != 'nt':
        print('::error::HOME pipe descriptor check requires Windows')
        return 1
    try:
        inspect_descriptor()
    except (OSError, ValueError, TypeError, AttributeError):
        print('::error::HOME in-memory pipe security descriptor validation failed')
        return 1
    print('::notice::HOME Windows parsed test pipe descriptor: SYSTEM owner, SYSTEM/admin DACL, high integrity; no real pipe or VPN tested')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
