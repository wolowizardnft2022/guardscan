"""T5.5 MalwareBazaar feed import. The format mirrors the real export (verified live, see docs/TASKS.md);
the hashes below are synthetic. The live download is exercised by `guardscan rules update --feeds`."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from guardscan import feeds
from guardscan.cli import app
from guardscan.db import Database

KEY = "0123456789abcdef0123456789abcdef0123456789abcdef"


def _sha(n: int) -> str:
    return hashlib.sha256(f"sample-{n}".encode()).hexdigest()


def _export(rows: int = 3, footer: int | None = None) -> str:
    head = (
        "################################################################\n"
        "# MalwareBazaar recent malware samples (CSV)                   #\n"
        "# Last updated: 2026-12-23 15:03:52 UTC                        #\n"
        "################################################################\n"
        '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
        '"mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n'
    )
    names = ["Invoice, March.exe", "a.js", "x.elf"]  # a comma inside a quoted name broke the old parser
    families = ["FormBook", "n/a", "Mirai"]
    body = "".join(
        f'"2026-12-23 15:0{i}:00", "{_sha(i)}", "m", "s", "r", "{names[i % 3]}", "exe", "application/x", '
        f'"{families[i % 3]}", "n/a", "n/a", "n/a", "n/a", "n/a"\n'
        for i in range(rows)
    )
    return head + body + f"# Number of entries: {rows if footer is None else footer}\n"


def _client(status: int = 200, text: str | None = None, seen: list[str] | None = None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        return httpx.Response(status, text=_export() if text is None else text)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_parse_real_format_including_commas_in_names() -> None:
    entries, stamp = feeds.parse_export(_export())
    assert entries == [(_sha(0), "FormBook"), (_sha(1), None), (_sha(2), "Mirai")]
    assert stamp == "2026-12-23 15:03:52 UTC"


@pytest.mark.parametrize(
    ("text", "match"),
    [
        (_export(footer=5), "incomplete"),
        (_export().rsplit("# Number", 1)[0], "truncated"),
        ("<html>login</html>", "not a MalwareBazaar export"),
    ],
)
def test_incomplete_or_wrong_exports_are_refused(text: str, match: str) -> None:
    with pytest.raises(feeds.FeedError, match=match):
        feeds.parse_export(text)


def test_fetch_uses_key_in_path_and_never_leaks_it(tmp_path: Path) -> None:
    seen: list[str] = []
    result = feeds.fetch_malwarebazaar(_client(seen=seen), KEY, tmp_path)
    assert seen == [f"https://mb-api.abuse.ch/v2/files/exports/{KEY}/recent.csv"] and len(result.entries) == 3
    for status, text in ((403, "denied"), (500, f"error for {KEY}")):
        with pytest.raises(feeds.FeedError) as info:
            feeds.fetch_malwarebazaar(_client(status, text), KEY, tmp_path / str(status))
        assert KEY not in str(info.value)

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}")

    with pytest.raises(feeds.FeedError) as info:
        feeds.fetch_malwarebazaar(httpx.Client(transport=httpx.MockTransport(boom)), KEY, tmp_path / "net")
    assert KEY not in str(info.value) and "<auth-key>" in str(info.value)


def test_respects_the_five_minute_fetch_interval(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 23, 15, 0, tzinfo=UTC)
    seen: list[str] = []
    assert not feeds.fetch_malwarebazaar(_client(seen=seen), KEY, tmp_path, now=t0).skipped
    assert feeds.fetch_malwarebazaar(_client(seen=seen), KEY, tmp_path, now=t0 + timedelta(minutes=4)).skipped
    assert not feeds.fetch_malwarebazaar(_client(seen=seen), KEY, tmp_path, now=t0 + timedelta(minutes=6)).skipped
    assert len(seen) == 2


def test_cli_import_without_key_fails_cleanly(data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GUARDSCAN_MB_KEY", raising=False)
    result = CliRunner().invoke(app, ["rules", "update", "--feeds", "--data-dir", str(data_dir)])
    assert result.exit_code == 2 and "GUARDSCAN_MB_KEY" in result.output


def test_imported_hash_is_a_critical_known_bad_hit(tmp_path: Path, data_dir: Path) -> None:
    import json

    target = tmp_path / "t"
    target.mkdir()
    payload = b"harmless bytes standing in for a sample listed by the feed"
    (target / "dropper.bin").write_bytes(payload)
    entries = [(hashlib.sha256(payload).hexdigest(), "FormBook")]
    db = Database(data_dir / "guardscan.db")
    try:
        assert db.add_known_bad(entries, source=feeds.MB_SOURCE) == 1
        assert db.add_known_bad(entries, source=feeds.MB_SOURCE) == 0
    finally:
        db.close()
    result = CliRunner().invoke(app, ["scan", str(target), "--data-dir", str(data_dir), "--json"])
    assert result.exit_code == 1, result.output
    hit = next(f for f in json.loads(result.stdout)["findings"] if f["rule_id"] == "GS-HASH-001")
    assert hit["severity"] == "critical" and "FormBook" in hit["reason"]
