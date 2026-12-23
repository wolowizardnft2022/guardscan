"""Binary and file-anomaly inspection: dispatch by magic bytes, plus entropy of unknown blobs."""

from __future__ import annotations

from guardscan.analyzers import SOURCE_EXTENSIONS
from guardscan.binary import elf, macho, magic, pe
from guardscan.binary.entropy import PACKED_THRESHOLD, shannon
from guardscan.context import FileContext
from guardscan.models import Finding, Severity

MIN_BLOB_BYTES = 4096


def inspect(ctx: FileContext) -> list[Finding]:
    kind = magic.sniff(ctx.data)
    findings = magic.inspect_name(ctx) + magic.inspect_mismatch(ctx, kind)
    if ctx.truncated:
        return findings  # only the head was read: structure/entropy checks would be unreliable
    if kind == "pe":
        findings += pe.inspect(ctx)
    elif kind == "elf":
        findings += elf.inspect(ctx)
    elif kind in ("macho", "macho-fat"):
        findings += macho.inspect(ctx)
    elif kind is None and not ctx.is_text and len(ctx.data) >= MIN_BLOB_BYTES:
        findings += _blob_entropy(ctx)
    return findings


def _blob_entropy(ctx: FileContext) -> list[Finding]:
    entropy = shannon(ctx.data)
    if entropy <= PACKED_THRESHOLD:
        return []
    disguised = ctx.suffix in magic.EXEC_EXTS or ctx.suffix in SOURCE_EXTENSIONS
    return [
        ctx.finding(
            rule_id="GS-BIN-010",
            # Plain data blobs (catalogs, caches, compressed assets) are routinely high-entropy: INFO only.
            # Measured on real System32: 4,525 LOW hits, none meaningful.
            severity=Severity.MEDIUM if disguised else Severity.INFO,
            category="packer",
            engine="entropy",
            offset=0,
            evidence=f"H={entropy:.2f} bits/byte over {len(ctx.data)} bytes",
            reason=f"Unrecognised high-entropy content (H={entropy:.2f} > {PACKED_THRESHOLD}): encrypted/packed payload"
            + (f" stored under a {ctx.suffix} extension" if disguised else ""),
            action="Identify the file's origin; encrypted blobs next to loaders are a red flag",
        )
    ]
