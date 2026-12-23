"""Machine-readable report (stable top-level keys; findings sorted by severity)."""

from __future__ import annotations

import json

from guardscan import __version__
from guardscan.models import ScanReport, Severity

FORMAT_VERSION = 1


def render(report: ScanReport, min_severity: Severity = Severity.INFO) -> str:
    body = {
        "format_version": FORMAT_VERSION,
        "guardscan_version": __version__,
        "summary": report.file_counts(),
        **report.model_dump(mode="json", exclude={"results"}),
        "findings": [f.model_dump(mode="json") for f in report.findings(min_severity)],
        "files": [
            {
                "path": r.path,
                "size": r.size,
                "sha256": r.sha256,
                "cached": r.cached,
                "note": r.note,
                "max_severity": r.max_severity.value if r.max_severity else None,
            }
            for r in report.results
        ],
    }
    return json.dumps(body, indent=2, ensure_ascii=False)
