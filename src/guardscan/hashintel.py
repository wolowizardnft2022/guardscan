"""Hash intelligence: local known-bad DB (always on) and optional online lookups that send only SHA-256."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import PurePosixPath

import httpx

from guardscan.binary.magic import EXEC_EXTS
from guardscan.db import Database
from guardscan.models import FileResult, Finding, Severity

MB_URL = "https://mb-api.abuse.ch/api/v1/"
VT_URL = "https://www.virustotal.com/api/v3/files/{}"
LOOKUP_TTL = timedelta(days=7)
VT_INTERVAL_S = 15.0  # free tier: 4 requests/minute
MAX_ONLINE = 200
BINARY_EXTS = EXEC_EXTS | {".dll", ".so", ".dylib", ".sys", ".bin", ".elf", ".apk", ".deb", ".rpm", ".pkg", ".dmg"}
ENGINE = "hashintel"


def _finding(result: FileResult, rule_id: str, severity: Severity, reason: str, action: str) -> Finding:
    return Finding(
        path=result.path,
        rule_id=rule_id,
        severity=severity,
        category="known-malware",
        engine=ENGINE,
        offset=0,
        evidence=f"sha256={result.sha256}",
        reason=reason,
        action=action,
    )


def apply_known_bad(db: Database, results: list[FileResult]) -> list[FileResult]:
    hits = db.known_bad([r.sha256 for r in results if r.sha256])
    out = []
    for r in results:
        row = hits.get(r.sha256 or "")
        if row is None:
            out.append(r)
            continue
        name = f" ({row['name']})" if row["name"] else ""
        extra = _finding(
            r,
            "GS-HASH-001",
            Severity.CRITICAL,
            f"SHA-256 is in the local known-bad list{name}, source: {row['source']}",
            "Quarantine; this exact file is known malware",
        )
        out.append(r.model_copy(update={"findings": [extra, *r.findings]}))
    return out


@dataclass
class OnlineLookup:
    db: Database
    client: httpx.Client
    mb_key: str | None
    vt_key: str | None
    sleep: Callable[[float], None] = time.sleep
    notices: list[str] = field(default_factory=list)
    _vt_last: float = 0.0
    _disabled: set[str] = field(default_factory=set)

    @classmethod
    def from_env(cls, db: Database, client: httpx.Client | None = None) -> OnlineLookup:
        lookup = cls(
            db,
            client or httpx.Client(timeout=20.0, headers={"User-Agent": "guardscan"}),
            os.environ.get("GUARDSCAN_MB_KEY"),
            os.environ.get("VT_API_KEY"),
        )
        if not lookup.mb_key:
            lookup.notices.append("MalwareBazaar skipped: set GUARDSCAN_MB_KEY (abuse.ch Auth-Key)")
        if not lookup.vt_key:
            lookup.notices.append("VirusTotal skipped: set VT_API_KEY")
        return lookup

    def apply(self, results: list[FileResult]) -> list[FileResult]:
        candidates = [r for r in results if r.sha256 and _worth_lookup(r)][:MAX_ONLINE]
        extra: dict[str, list[Finding]] = {}
        for r in candidates:
            found = self._check(r)
            if found:
                extra[r.path] = found
        return [
            r.model_copy(update={"findings": [*extra[r.path], *r.findings]}) if r.path in extra else r for r in results
        ]

    def _check(self, r: FileResult) -> list[Finding]:
        assert r.sha256 is not None
        findings = []
        for provider in ("malwarebazaar", "virustotal"):
            verdict, detail = self._lookup(provider, r.sha256)
            if verdict == "malicious":
                findings.append(
                    _finding(
                        r,
                        "GS-HASH-002" if provider == "malwarebazaar" else "GS-HASH-003",
                        Severity.CRITICAL,
                        f"{provider}: {detail}",
                        "Quarantine; the hash is known malware",
                    )
                )
            elif verdict == "suspicious":
                findings.append(
                    _finding(
                        r,
                        "GS-HASH-003",
                        Severity.MEDIUM,
                        f"{provider}: {detail}",
                        "Review; a few engines flag this hash",
                    )
                )
        return findings

    def _lookup(self, provider: str, sha256: str) -> tuple[str, str]:
        cached = self.db.cached_lookup(sha256, provider, LOOKUP_TTL)
        if cached:
            return cached["verdict"], cached["detail"]
        key = self.mb_key if provider == "malwarebazaar" else self.vt_key
        if not key or provider in self._disabled:
            return "skipped", ""
        try:
            verdict, detail = (
                self._malwarebazaar(sha256, key) if provider == "malwarebazaar" else self._virustotal(sha256, key)
            )
        except (httpx.HTTPError, json.JSONDecodeError, KeyError, TypeError) as exc:
            self._disabled.add(provider)
            self.notices.append(f"{provider} lookups stopped: {type(exc).__name__}: {exc}")
            return "error", ""
        if verdict in ("malicious", "suspicious", "clean", "unknown"):
            self.db.store_lookup(sha256, provider, verdict, detail)
        return verdict, detail

    def _malwarebazaar(self, sha256: str, key: str) -> tuple[str, str]:
        resp = self.client.post(MB_URL, data={"query": "get_info", "hash": sha256}, headers={"Auth-Key": key})
        resp.raise_for_status()
        body = resp.json()
        status = body.get("query_status")
        if status == "ok" and body.get("data"):
            item = body["data"][0]
            return "malicious", f"signature={item.get('signature') or 'unknown'}, tags={item.get('tags') or []}"
        if status == "hash_not_found":
            return "unknown", "not in MalwareBazaar"
        raise httpx.HTTPError(f"unexpected query_status {status!r}")

    def _virustotal(self, sha256: str, key: str) -> tuple[str, str]:
        wait = VT_INTERVAL_S - (time.monotonic() - self._vt_last)
        if self._vt_last and wait > 0:
            self.sleep(wait)
        self._vt_last = time.monotonic()
        resp = self.client.get(VT_URL.format(sha256), headers={"x-apikey": key})
        if resp.status_code == 404:
            return "unknown", "not in VirusTotal"
        resp.raise_for_status()
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = int(stats.get("malicious", 0))
        detail = f"{malicious}/{sum(int(v) for v in stats.values())} engines flag it"
        if malicious >= 5:
            return "malicious", detail
        return ("suspicious", detail) if malicious else ("clean", detail)


def _worth_lookup(r: FileResult) -> bool:
    if any(f.severity is not Severity.INFO for f in r.findings):
        return True
    return PurePosixPath(r.path).suffix.lower() in BINARY_EXTS
