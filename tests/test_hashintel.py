"""Hash intelligence: local known-bad list and online lookups (mocked HTTP; only hashes are sent)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from guardscan import hashintel
from guardscan.db import Database
from guardscan.models import FileResult
from guardscan.rules_admin import parse_hash_file

SHA_BAD = "a" * 64
SHA_OK = "b" * 64


@pytest.fixture
def db(data_dir: Path) -> Database:
    database = Database(data_dir / "guardscan.db")
    yield database  # type: ignore[misc]
    database.close()


def test_known_bad_adds_critical(db: Database) -> None:
    db.add_known_bad([(SHA_BAD, "AgentTesla")], source="feed.txt")
    results = [FileResult(path="x.exe", size=1, sha256=SHA_BAD), FileResult(path="y.exe", size=1, sha256=SHA_OK)]
    out = hashintel.apply_known_bad(db, results)
    assert [f.rule_id for f in out[0].findings] == ["GS-HASH-001"]
    assert "AgentTesla" in out[0].findings[0].reason and out[1].findings == []


def test_parse_hash_file_plain_and_mb_csv(tmp_path: Path) -> None:
    feed = tmp_path / "feed.csv"
    feed.write_text(
        "# comment\n"
        f"{SHA_OK.upper()}\n"
        f'"2026-01-01 00:00:00","{SHA_BAD}","md5","sha1","rep","f.exe","exe","application/x-dosexec","Lumma"\n'
        "not a hash\n"
    )
    assert parse_hash_file(feed) == [(SHA_OK, None), (SHA_BAD, "Lumma")]


def test_online_lookup_sends_only_hash_and_caches(db: Database) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "mb-api.abuse.ch":
            assert request.headers["Auth-Key"] == "mbkey"
            return httpx.Response(200, json={"query_status": "ok", "data": [{"signature": "Lumma", "tags": ["x"]}]})
        assert request.headers["x-apikey"] == "vtkey"
        stats = {"malicious": 2, "undetected": 60, "harmless": 0, "suspicious": 0}
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats}}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    lookup = hashintel.OnlineLookup(db, client, "mbkey", "vtkey", sleep=lambda _s: None)
    result = FileResult(path="tool.exe", size=10, sha256=SHA_BAD)
    out = lookup.apply([result])
    assert {(f.rule_id, f.severity.value) for f in out[0].findings} == {
        ("GS-HASH-002", "critical"),
        ("GS-HASH-003", "medium"),
    }
    for request in seen:
        body = request.content.decode()
        assert body in ("", f"query=get_info&hash={SHA_BAD}")  # only the hash leaves the machine
    assert len(seen) == 2
    lookup.apply([result])
    assert len(seen) == 2, "second lookup must come from the 7-day cache"


def test_online_lookup_skips_clean_text_files_and_handles_errors(db: Database) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, json={"error": "bad key"})

    lookup = hashintel.OnlineLookup(db, httpx.Client(transport=httpx.MockTransport(handler)), "k", None)
    text_file = FileResult(path="notes.txt", size=3, sha256=SHA_OK)
    assert lookup.apply([text_file]) == [text_file] and calls == 0
    binary = FileResult(path="a.dll", size=3, sha256=SHA_OK)
    assert lookup.apply([binary, binary.model_copy(update={"path": "b.dll"})])[0].findings == []
    assert calls == 1, "provider is disabled after the first hard error"
    assert any("malwarebazaar lookups stopped" in n for n in lookup.notices)


def test_from_env_reports_missing_keys(db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GUARDSCAN_MB_KEY", raising=False)
    monkeypatch.delenv("VT_API_KEY", raising=False)
    lookup = hashintel.OnlineLookup.from_env(
        db, httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    )
    assert len(lookup.notices) == 2
    assert lookup.apply([FileResult(path="a.exe", size=1, sha256=SHA_BAD)])[0].findings == []
    assert json.dumps(lookup.notices)
