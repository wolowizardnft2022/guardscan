"""`deps`: lockfile parsing, OSV result handling and privacy. OSV is replaced by a local transport here;
live verification against api.osv.dev is recorded in docs/TASKS.md (T5.4)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from guardscan import deps
from guardscan.models import Severity

DEMO = Path(__file__).parent / "fixtures" / "deps"


def _parse(rel: str) -> deps.Parsed:
    return deps.parse(DEMO / rel, rel)


def _pairs(parsed: deps.Parsed) -> set[tuple[str, str, str]]:
    return {(p.ecosystem, p.name, p.version) for p in parsed.packages}


def test_npm_lock_v3_skips_private_and_links() -> None:
    parsed = _parse("web/package-lock.json")
    assert _pairs(parsed) == {
        ("npm", "event-stream", "3.3.6"),
        ("npm", "flatmap-stream", "0.1.1"),
        ("npm", "ua-parser-js", "0.7.29"),
        ("npm", "lodash", "4.17.21"),
        ("npm", "lodash", "4.17.15"),
    }
    assert parsed.private == 2
    assert {p.line for p in parsed.packages if p.name == "event-stream"} == {9}


def test_yarn_pnpm_requirements_poetry_pipfile() -> None:
    yarn = _parse("legacy/yarn.lock")
    assert _pairs(yarn) == {("npm", "minimist", "0.0.8"), ("npm", "left-pad", "1.3.0")} and yarn.private == 1
    pnpm = _parse("ui/pnpm-lock.yaml")
    assert _pairs(pnpm) == {("npm", "@babel/traverse", "7.22.0"), ("npm", "react", "18.2.0")} and pnpm.private == 1
    req = _parse("api/requirements.txt")
    assert _pairs(req) == {("PyPI", "ctx", "0.2.6"), ("PyPI", "requests", "2.19.0")}
    assert (req.private, req.unpinned) == (1, 1)
    poetry = _parse("tools/poetry.lock")
    assert _pairs(poetry) == {("PyPI", "urllib3", "1.24.1")} and poetry.private == 1
    assert _pairs(_parse("svc/Pipfile.lock")) == {("PyPI", "jinja2", "2.10"), ("PyPI", "six", "1.16.0")}


def test_real_uv_lock_of_this_repo() -> None:
    parsed = deps.parse(Path(__file__).parents[1] / "uv.lock", "uv.lock")
    names = {p.name for p in parsed.packages}
    assert {"httpx", "pydantic", "yara-x", "pefile", "oletools"} <= names
    assert "guardscan" not in names and parsed.private >= 1  # the editable project itself is never sent


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ],
)
def test_cvss3(vector: str, score: float) -> None:
    assert deps.cvss3_score(vector) == score


@pytest.mark.parametrize(
    ("vuln", "malicious"),
    [
        ({"id": "MAL-2025-1"}, True),
        ({"id": "GHSA-x", "database_specific": {"cwe_ids": ["CWE-506"]}}, True),
        ({"id": "GHSA-y", "summary": "Embedded Malicious Code in ctx"}, True),
        ({"id": "GHSA-z", "summary": "Embedded malware in ua-parser-js"}, True),
        ({"id": "CVE-1", "summary": "Malware detection bypass in scanner-lib"}, False),
        ({"id": "GHSA-w", "summary": "Prototype Pollution in lodash"}, False),
    ],
)
def test_malware_markers(vuln: dict, malicious: bool) -> None:
    assert deps.is_malicious(vuln) is malicious


def test_aliases_are_one_finding_and_withdrawn_dropped() -> None:
    pkg = deps.Package("PyPI", "requests", "2.19.0", "r.txt", 3)
    vulns = [
        {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x84v"], "summary": "dup"},
        {
            "id": "GHSA-x84v",
            "aliases": ["CVE-2018-18074"],
            "summary": "Creds",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {"package": {"ecosystem": "PyPI", "name": "Requests"}, "ranges": [{"events": [{"fixed": "2.20.0"}]}]}
            ],
        },
        {"id": "GHSA-old", "withdrawn": "2020-01-01", "summary": "gone"},
    ]
    [finding] = deps.findings_for(pkg, vulns)
    assert (finding.rule_id, finding.severity, finding.line) == ("GHSA-x84v", Severity.HIGH, 3)
    assert finding.action == "Upgrade to 2.20.0 or later"


def _fake_osv(sent: list[dict], db: dict[tuple[str, str], list[str]], records: dict[str, dict]) -> httpx.Client:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            body = json.loads(request.content)
            sent.append(body)
            results = []
            for q in body["queries"]:
                ids = db.get((q["package"]["name"], q["version"]), [])
                page = 0 if "page_token" not in q else int(q["page_token"])
                chunk, more = ids[page : page + 1], page + 1 < len(ids)  # one per page: exercises pagination
                results.append(
                    {"vulns": [{"id": i, "modified": "m1"} for i in chunk]}
                    | ({"next_page_token": str(page + 1)} if more else {})
                )
            return httpx.Response(200, json={"results": results})
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        sent.append({"get": vuln_id})
        return httpx.Response(200, json=records[vuln_id] | {"id": vuln_id, "modified": "m1"})

    return httpx.Client(transport=httpx.MockTransport(handle))


def test_check_end_to_end_privacy_pagination_cache(tmp_path: Path) -> None:
    sent: list[dict] = []
    db = {("flatmap-stream", "0.1.1"): ["MAL-2025-20690", "GHSA-9x64"], ("ctx", "0.2.6"): ["GHSA-67r3"]}
    records = {
        "MAL-2025-20690": {"summary": "Malicious code in flatmap-stream (npm)"},
        "GHSA-9x64": {"summary": "Malicious Package in flatmap-stream", "database_specific": {"cwe_ids": ["CWE-506"]}},
        "GHSA-67r3": {"summary": "Embedded Malicious Code in ctx", "database_specific": {"severity": "CRITICAL"}},
    }
    osv = deps.Osv(_fake_osv(sent, db, records), cache_dir=tmp_path / "osv")
    result = deps.check(DEMO, osv)
    found = {(f.rule_id, f.severity, f.category) for r in result.results for f in r.findings}
    assert found == {
        ("MAL-2025-20690", Severity.CRITICAL, "malicious-package"),
        ("GHSA-9x64", Severity.CRITICAL, "malicious-package"),
        ("GHSA-67r3", Severity.CRITICAL, "malicious-package"),
    }
    outbound = json.dumps(sent)
    for private in ("acme", "internal-billing", "secret-sdk", "private-lib", "local-widgets", "shared", "Flask"):
        assert private not in outbound
    assert any("page_token" in q for body in sent if "queries" in body for q in body["queries"])
    assert result.private == 6 and result.unpinned == 1

    sent.clear()
    deps.check(DEMO, osv)  # advisory details now come from the cache (same `modified`)
    assert not [s for s in sent if "get" in s]


def test_osv_failure_is_an_error(tmp_path: Path) -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    with pytest.raises(deps.DepsError, match="OSV query failed"):
        deps.check(DEMO / "api" / "requirements.txt", deps.Osv(client))


def test_hostile_advisory_id_is_refused() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        count = len(json.loads(request.content)["queries"])
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "../../etc/passwd", "modified": "x"}]}] * count})

    osv = deps.Osv(httpx.Client(transport=httpx.MockTransport(handle)))
    with pytest.raises(deps.DepsError, match="unexpected advisory id"):
        deps.check(DEMO / "svc" / "Pipfile.lock", osv)


def test_discovery_honours_excludes_and_dot_dirs(tmp_path: Path) -> None:
    for rel in (".github/requirements.txt", "node_modules/x/package-lock.json", "a/b/yarn.lock", "skip/uv.lock"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("")
    found = {p.relative_to(tmp_path).as_posix() for p in deps.find_lockfiles(tmp_path, ["skip"])}
    assert found == {".github/requirements.txt", "a/b/yarn.lock"}
