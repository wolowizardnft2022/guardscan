"""Core data models shared by every engine and report."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown severity {value!r}; use one of {[s.value for s in cls]}") from exc


_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    rule_id: str
    severity: Severity
    category: str
    engine: str
    line: int | None = None
    offset: int | None = None
    evidence: str
    reason: str
    action: str
    member: str | None = None  # archive member path ("inner.zip!a/b.ps1") when found inside an archive

    @property
    def location(self) -> str:
        where = f"{self.path}!{self.member}" if self.member else self.path
        if self.line is not None:
            return f"{where}:{self.line}"
        if self.offset is not None:
            return f"{where}@0x{self.offset:x}"
        return where


class FileResult(BaseModel):
    path: str
    size: int
    sha256: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    cached: bool = False
    note: str | None = None

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


class Skipped(BaseModel):
    path: str
    reason: str


class ScanReport(BaseModel):
    root: str
    started_at: str
    finished_at: str
    duration_ms: int
    files_total: int
    files_scanned: int
    files_cached: int
    results: list[FileResult]
    skipped: list[Skipped]
    degraded: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    ruleset_digest: str
    ai_triage: list[AiTriage] = Field(default_factory=list)
    unit: str = Field(default="files", exclude=True)  # what results are: files, autostart entries, lockfiles

    def scanned_label(self) -> str:
        if self.unit == "files":
            return f"{self.files_scanned} files scanned ({self.files_cached} cached)"
        return f"{self.files_scanned} {self.unit} checked"

    def file_counts(self) -> dict[str, int]:
        """Files per highest severity; files with only INFO (or nothing) count as clean."""
        counts = {s.value: 0 for s in Severity if s is not Severity.INFO} | {"clean": 0}
        for result in self.results:
            top = result.max_severity
            if top is None or top is Severity.INFO:
                counts["clean"] += 1
            else:
                counts[top.value] += 1
        return counts

    def findings(self, min_severity: Severity = Severity.INFO) -> list[Finding]:
        out = [f for r in self.results for f in r.findings if f.severity.rank >= min_severity.rank]
        return sorted(out, key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.offset or 0))


class AiVerdict(BaseModel):
    """Strict schema the AI must return. Advisory only: never changes Layer 1 findings."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["malicious", "suspicious", "benign"]
    confidence: float = Field(ge=0.0, le=1.0)
    behavior_summary: str = Field(max_length=500)
    false_positive_likelihood: Literal["low", "medium", "high"]
    recommended_action: Literal["quarantine", "review", "ignore", "fix"]


class AiTriage(BaseModel):
    path: str
    provider: str
    model: str
    verdict: AiVerdict | None = None
    error: str | None = None


ScanReport.model_rebuild()
