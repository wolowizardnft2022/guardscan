"""Helpers shared by host adapters: judging hidden side-channel data (ADS / xattrs)."""

from __future__ import annotations

from guardscan.binary.magic import EXECUTABLE_KINDS, sniff
from guardscan.context import FileContext, printable_bytes
from guardscan.models import Finding, Severity

HIDDEN_DATA_MIN = 1024


def hidden_payload(ctx: FileContext, rule_id: str, label: str, head: bytes, size: int) -> Finding | None:
    """Finding for data hidden next to a file (alternate stream or extended attribute)."""
    kind = sniff(head)
    if kind in EXECUTABLE_KINDS or kind == "script":
        severity, what = Severity.CRITICAL, f"{kind} payload"
    elif size >= HIDDEN_DATA_MIN:
        severity, what = Severity.MEDIUM, f"{size} bytes of data"
    else:
        return None
    return ctx.finding(
        rule_id=rule_id,
        severity=severity,
        category="hidden-data",
        engine="host",
        evidence=f"{label}: {printable_bytes(head[:32])}",
        reason=f"{what} hidden in {label}",
        action="Inspect the hidden data; quarantine the file if unexpected",
    )
