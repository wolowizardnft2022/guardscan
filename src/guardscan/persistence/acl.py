""" "Could an attacker without admin rights plant a file here?", answered read-only.

The question is about an *unprivileged* user even when guardscan runs elevated or as root (CI runners do), where
a plain "can I write?" is always yes and means nothing.
- Windows: open the folder with FILE_ADD_FILE access (an ACL check that creates nothing). When elevated, do it while
  impersonating a restricted copy of our own token whose Administrators group is deny-only.
  `os.access` is useless here: it only reads the read-only attribute and calls System32 writable.
- POSIX: os.access for a normal user; as root, the folder's owner and mode bits.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path


def writable_by_unprivileged(folder: Path) -> bool:
    if sys.platform == "win32":
        return _windows(folder)
    if os.geteuid() != 0:
        return os.access(folder, os.W_OK | os.X_OK)
    try:
        st = folder.stat()
    except OSError:
        return False
    return bool(st.st_mode & stat.S_IWOTH) or st.st_uid != 0 or bool(st.st_mode & stat.S_IWGRP and st.st_gid != 0)


def _windows(folder: Path) -> bool:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.GetCurrentProcess.restype = wintypes.HANDLE

    def can_add_file() -> bool:
        handle = k32.CreateFileW(str(folder), 0x2, 0x7, None, 3, 0x02000000, None)  # FILE_ADD_FILE, OPEN_EXISTING
        if handle in (None, wintypes.HANDLE(-1).value):
            return False
        k32.CloseHandle(handle)
        return True

    if not ctypes.windll.shell32.IsUserAnAdmin():
        return can_add_file()

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.CreateWellKnownSid.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    adv.CreateRestrictedToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(SidAndAttributes),
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.DuplicateToken.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.POINTER(wintypes.HANDLE)]
    adv.SetThreadToken.argtypes = [ctypes.c_void_p, wintypes.HANDLE]

    token, restricted, impersonation = wintypes.HANDLE(), wintypes.HANDLE(), wintypes.HANDLE()
    sid = ctypes.create_string_buffer(68)
    size = wintypes.DWORD(68)
    win_builtin_administrators_sid, disable_max_privilege, security_impersonation = 26, 0x1, 2
    try:
        if not (
            adv.OpenProcessToken(k32.GetCurrentProcess(), 0x2 | 0x8 | 0x1 | 0x4, ctypes.byref(token))
            and adv.CreateWellKnownSid(win_builtin_administrators_sid, None, sid, ctypes.byref(size))
        ):
            return False
        deny = SidAndAttributes(ctypes.cast(sid, ctypes.c_void_p), 0)
        if not (
            adv.CreateRestrictedToken(
                token, disable_max_privilege, 1, ctypes.byref(deny), 0, None, 0, None, ctypes.byref(restricted)
            )
            and adv.DuplicateToken(restricted, security_impersonation, ctypes.byref(impersonation))
            and adv.SetThreadToken(None, impersonation)
        ):
            return False  # cannot drop admin rights: make no claim
        try:
            return can_add_file()
        finally:
            adv.RevertToSelf()
    finally:
        for handle in (impersonation, restricted, token):
            if handle:
                k32.CloseHandle(handle)
