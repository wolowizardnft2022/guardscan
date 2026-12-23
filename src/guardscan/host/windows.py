"""Windows: NTFS alternate data streams via FindFirstStreamW (ctypes, no shell)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from pathlib import Path

from guardscan.context import FileContext
from guardscan.host.common import hidden_payload
from guardscan.models import Finding, Severity

_MAX_PATH = 260
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_BENIGN_STREAMS = frozenset(
    {"::$DATA", ":Zone.Identifier:$DATA", ":SmartScreen:$DATA", ":com.dropbox.attrs:$DATA", ":OECustomProperty:$DATA"}
)


class _StreamData(ctypes.Structure):
    _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", ctypes.c_wchar * (_MAX_PATH + 36))]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_find_first = _kernel32.FindFirstStreamW
_find_first.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(_StreamData), wintypes.DWORD]
_find_first.restype = wintypes.HANDLE
_find_next = _kernel32.FindNextStreamW
_find_next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_StreamData)]
_find_next.restype = wintypes.BOOL
_find_close = _kernel32.FindClose
_find_close.argtypes = [wintypes.HANDLE]


def list_streams(path: str) -> list[tuple[str, int]]:
    data = _StreamData()
    handle = _find_first(path, 0, ctypes.byref(data), 0)
    if handle in (None, _INVALID_HANDLE):
        return []  # no streams, or a filesystem without ADS support (FAT, network shares)
    streams: list[tuple[str, int]] = []
    try:
        while True:
            streams.append((data.cStreamName, data.StreamSize))
            if not _find_next(handle, ctypes.byref(data)):
                break
    finally:
        _find_close(handle)
    return streams


def inspect(ctx: FileContext, _mode: int) -> list[Finding]:
    findings: list[Finding] = []
    path = str(ctx.path)
    for name, size in list_streams(path):
        if name == "::$DATA":
            continue
        stream = name.removesuffix(":$DATA")
        try:
            with Path(path + stream).open("rb") as fh:
                head = fh.read(4096)
        except OSError as exc:
            findings.append(
                ctx.finding(
                    rule_id="GS-HOST-001",
                    severity=Severity.LOW,
                    category="hidden-data",
                    engine="host",
                    evidence=stream,
                    reason=f"Alternate data stream {stream} ({size} bytes) unreadable: {exc.strerror}",
                    action="Inspect the stream manually",
                )
            )
            continue
        if name == ":Zone.Identifier:$DATA":
            origin = next(
                (
                    ln.split("=", 1)[1]
                    for ln in head.decode("utf-8", "replace").splitlines()
                    if ln.startswith(("HostUrl=", "ReferrerUrl="))
                ),
                "unknown",
            )
            findings.append(
                ctx.finding(
                    rule_id="GS-HOST-002",
                    severity=Severity.INFO,
                    category="provenance",
                    engine="host",
                    evidence=f"Zone.Identifier HostUrl={origin}",
                    reason="File was downloaded (Mark-of-the-Web)",
                    action="None",
                )
            )
            continue
        if name in _BENIGN_STREAMS:
            continue
        finding = hidden_payload(ctx, "GS-HOST-003", f"NTFS stream {stream}", head, size)
        if finding:
            findings.append(finding)
    return findings
