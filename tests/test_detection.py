"""Every synthetic threat is detected with its expected rule; every finding is evidence-backed."""

from __future__ import annotations

import pytest

from guardscan.models import ScanReport, Severity
from tests.threats import EXPECTED


@pytest.mark.parametrize("rel", sorted(EXPECTED))
def test_expected_rule_fires(threat_report: ScanReport, rel: str) -> None:
    result = next((r for r in threat_report.results if r.path == rel), None)
    assert result is not None, f"{rel} was not scanned"
    ids = {f.rule_id for f in result.findings}
    mentioned = " ".join(f.reason for f in result.findings)
    assert EXPECTED[rel] in ids or EXPECTED[rel] in mentioned, f"{rel}: got {sorted(ids)}"
    assert result.max_severity is not None and result.max_severity.rank >= Severity.MEDIUM.rank


def test_findings_are_evidence_backed(threat_report: ScanReport) -> None:
    for finding in threat_report.findings():
        assert finding.path and finding.rule_id and finding.reason and finding.action
        assert finding.line is not None or finding.offset is not None or finding.engine in {"anomaly", "host"}, finding


def test_secret_values_are_redacted(threat_report: ScanReport) -> None:
    secret = "AKIA" + "Q3ZL7RTW4PXN2M5K"
    dumped = threat_report.model_dump_json()
    assert secret not in dumped
    assert "AKIA...[redacted, 16 chars]" in dumped
