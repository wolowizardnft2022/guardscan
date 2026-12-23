"""macOS: SUID/SGID plus extended attributes via libc listxattr/getxattr (os.listxattr is Linux-only)."""

from __future__ import annotations

import ctypes
import ctypes.util

from guardscan.context import FileContext
from guardscan.host.posix import suid_findings, xattr_findings
from guardscan.models import Finding

XATTR_NOFOLLOW = 0x0001
_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
_libc.listxattr.restype = ctypes.c_ssize_t
_libc.getxattr.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    ctypes.c_int,
]
_libc.getxattr.restype = ctypes.c_ssize_t


def list_xattrs(path: bytes) -> list[str]:
    size = _libc.listxattr(path, None, 0, XATTR_NOFOLLOW)
    if size <= 0:
        return []
    buf = ctypes.create_string_buffer(size)
    size = _libc.listxattr(path, buf, size, XATTR_NOFOLLOW)
    if size <= 0:
        return []
    return [n.decode("utf-8", "replace") for n in buf.raw[:size].split(b"\x00") if n]


def get_xattr(path: bytes, name: str) -> bytes:
    key = name.encode()
    size = _libc.getxattr(path, key, None, 0, 0, XATTR_NOFOLLOW)
    if size < 0:
        raise OSError(ctypes.get_errno(), f"getxattr failed for {name}")
    buf = ctypes.create_string_buffer(size)
    size = _libc.getxattr(path, key, buf, size, 0, XATTR_NOFOLLOW)
    if size < 0:
        raise OSError(ctypes.get_errno(), f"getxattr failed for {name}")
    return buf.raw[:size]


def inspect(ctx: FileContext, mode: int) -> list[Finding]:
    path = str(ctx.path).encode()
    return suid_findings(ctx, mode) + xattr_findings(ctx, list_xattrs(path), lambda n: get_xattr(path, n))
