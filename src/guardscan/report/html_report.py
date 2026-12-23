"""Self-contained HTML report: inline CSS, no JavaScript, every value passed through html.escape."""

from __future__ import annotations

from html import escape

from guardscan import __version__
from guardscan.models import ScanReport, Severity

_COLORS = {
    Severity.CRITICAL: "#b00020",
    Severity.HIGH: "#d9480f",
    Severity.MEDIUM: "#b7791f",
    Severity.LOW: "#2b6cb0",
    Severity.INFO: "#718096",
}
_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem;color:#1a202c;background:#fff}
h1{font-size:1.4rem;margin:0 0 .25rem}.meta{color:#4a5568;margin-bottom:1rem}
.chips{display:flex;gap:.5rem;flex-wrap:wrap;margin:1rem 0}.chip{padding:.35rem .7rem;border-radius:999px;
color:#fff;font-weight:600}.clean{background:#2f855a}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #e2e8f0;padding:.45rem;text-align:left;
vertical-align:top}th{background:#f7fafc}code{font:12px/1.4 ui-monospace,Consolas,monospace;white-space:pre-wrap;
word-break:break-all}.sev{color:#fff;border-radius:4px;padding:.1rem .4rem;font-weight:700;font-size:12px}
.reason{color:#4a5568}.warn{background:#fff5f5;border-left:4px solid #b00020;padding:.5rem 1rem}
"""


def render(report: ScanReport, min_severity: Severity = Severity.LOW) -> str:
    counts = report.file_counts()
    chips = (
        "".join(
            f'<span class="chip" style="background:{_COLORS[s]}">{s.value.upper()} {counts[s.value]}</span>'
            for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        )
        + f'<span class="chip clean">CLEAN {counts["clean"]}</span>'
    )
    warnings = "".join(f'<p class="warn">{escape(w)}</p>' for w in report.degraded + report.warnings)
    rows = "".join(
        "<tr>"
        f'<td><span class="sev" style="background:{_COLORS[f.severity]}">{f.severity.value.upper()}</span></td>'
        f"<td><code>{escape(f.location)}</code></td><td>{escape(f.rule_id)}</td>"
        f'<td><code>{escape(f.evidence)}</code><div class="reason">{escape(f.reason)}</div></td>'
        f"<td>{escape(f.action)}</td></tr>"
        for f in report.findings(min_severity)
    )
    table = (
        "<table><thead><tr><th>Severity</th><th>Location</th><th>Rule</th><th>Evidence / reason</th>"
        f"<th>Action</th></tr></thead><tbody>{rows}</tbody></table>"
        if rows
        else f"<p>No findings at {escape(min_severity.value)} or above.</p>"
    )
    ai = ""
    if report.ai_triage:
        ai_rows = "".join(
            f"<tr><td><code>{escape(t.path)}</code></td>"
            + (
                f"<td>{escape(t.verdict.verdict)}</td><td>{t.verdict.confidence:.2f}</td>"
                f"<td>{escape(t.verdict.false_positive_likelihood)}</td><td>{escape(t.verdict.recommended_action)}</td>"
                f"<td>{escape(t.verdict.behavior_summary)}</td>"
                if t.verdict
                else f'<td colspan="5" class="reason">error: {escape(t.error or "")}</td>'
            )
            + "</tr>"
            for t in report.ai_triage
        )
        first = report.ai_triage[0]
        ai = (
            f"<h2>AI triage (advisory: {escape(first.provider)}:{escape(first.model)}; does not change the "
            "findings above)</h2><table><thead><tr><th>File</th><th>Verdict</th><th>Confidence</th><th>FP risk</th>"
            f"<th>Suggests</th><th>Behaviour (model's words)</th></tr></thead><tbody>{ai_rows}</tbody></table>"
        )
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>guardscan report - {escape(report.root)}</title><style>{_CSS}</style></head><body>"
        f'<h1>guardscan report</h1><div class="meta">{escape(report.root)} &middot; {escape(report.started_at)} '
        f"&middot; {report.files_scanned} files ({report.files_cached} cached), {len(report.skipped)} skipped, "
        f"{report.duration_ms / 1000:.2f}s &middot; guardscan {escape(__version__)}</div>"
        f'<div class="chips">{chips}</div>{warnings}{table}{ai}</body></html>'
    )
