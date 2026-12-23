"""Threat-intel feeds imported into the local known_bad table (T5.5): abuse.ch MalwareBazaar recent export.

MalwareBazaar retired its public exports on 2026-10-21. The export now lives at
https://mb-api.abuse.ch/v2/files/exports/<Auth-Key>/recent.csv: hashes first seen in the last 48 hours,
regenerated every 5 minutes. The Auth-Key is part of the URL, so it is redacted from every message, and the
URL is never printed. abuse.ch asks clients not to fetch more often than every 5 minutes, so a newer fetch is
skipped (see MIN_INTERVAL). Only hashes are stored; nothing is downloaded but the CSV.
"""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

MB_EXPORT = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
MB_SOURCE = "malwarebazaar:recent"
MIN_INTERVAL = timedelta(minutes=5)
MAX_EXPORT = 64 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FOOTER = re.compile(r"^#\s*Number of entries:\s*(\d+)\s*$", re.MULTILINE)


class FeedError(Exception):
    """The feed could not be fetched or did not look like a complete MalwareBazaar export; nothing was imported."""


@dataclass
class FeedResult:
    entries: list[tuple[str, str | None]]  # (sha256, malware family or None)
    generated: str  # "Last updated" line of the export
    skipped: bool = False  # fetched less than MIN_INTERVAL ago: not fetched again


def parse_export(text: str) -> tuple[list[tuple[str, str | None]], str]:
    """Rows of a MalwareBazaar CSV export (`"a", "b", ...`; names may contain commas) and its timestamp.

    The footer `# Number of entries: N` must match the rows read, so a truncated download is rejected."""
    if "MalwareBazaar" not in text[:400]:
        raise FeedError("response is not a MalwareBazaar export")
    footer = _FOOTER.search(text)
    if footer is None:
        raise FeedError("export has no '# Number of entries' footer: truncated download")
    stamp = re.search(r"Last updated:\s*([^#\n]+?)\s*#?\s*$", text[:1000], re.MULTILINE)
    entries = _rows(line for line in text.splitlines() if line and not line.startswith("#"))
    if len(entries) != int(footer.group(1)):
        raise FeedError(f"export lists {footer.group(1)} entries but {len(entries)} rows parsed: incomplete download")
    return entries, stamp.group(1) if stamp else "unknown"


def _rows(lines: Iterable[str]) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = []
    for row in csv.reader(lines, skipinitialspace=True):
        if len(row) < 9:
            continue
        sha = row[1].strip().lower()
        if not _SHA256.fullmatch(sha):
            continue
        family = row[8].strip()
        out.append((sha, None if family in ("", "n/a") else family))
    return out


def fetch_malwarebazaar(client: httpx.Client, key: str, state_dir: Path, now: datetime | None = None) -> FeedResult:
    now = now or datetime.now(UTC)
    state = state_dir / "malwarebazaar.json"
    try:
        last = json.loads(state.read_text(encoding="utf-8"))
        if now - datetime.fromisoformat(last["fetched_at"]) < MIN_INTERVAL:
            return FeedResult([], str(last.get("generated", "")), skipped=True)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    if not re.fullmatch(r"[0-9a-fA-F]{16,128}", key):
        raise FeedError("GUARDSCAN_MB_KEY does not look like an abuse.ch Auth-Key (hex)")
    try:
        resp = client.get(MB_EXPORT.format(key=key), timeout=120, follow_redirects=True)
    except httpx.HTTPError as exc:
        raise FeedError(f"download failed: {type(exc).__name__}: {_redact(str(exc), key)}") from None
    if resp.status_code in (401, 403):
        raise FeedError(f"abuse.ch rejected the Auth-Key (HTTP {resp.status_code})")
    if resp.status_code != 200:
        raise FeedError(f"abuse.ch answered HTTP {resp.status_code}: {_redact(resp.text[:200], key)}")
    if len(resp.content) > MAX_EXPORT:
        raise FeedError("export is unexpectedly large; refusing")
    entries, generated = parse_export(resp.text)
    state_dir.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({"fetched_at": now.isoformat(), "generated": generated, "entries": len(entries)}))
    return FeedResult(entries, generated)


def _redact(text: str, key: str) -> str:
    return text.replace(key, "<auth-key>") if key else text
