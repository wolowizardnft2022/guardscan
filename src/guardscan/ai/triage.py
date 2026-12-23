"""Triage Layer 1 hits (MEDIUM+) with an LLM; output is schema-validated and kept apart from Layer 1."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pydantic import ValidationError

from guardscan.ai.prompt import build_prompt
from guardscan.ai.providers import Provider, ProviderError
from guardscan.context import FileContext
from guardscan.models import AiTriage, AiVerdict, FileResult, ScanReport, Severity

MAX_PARALLEL = 2
MAX_READ_BYTES = 50 * 1024 * 1024
_FENCE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL)


def candidates(report: ScanReport) -> list[FileResult]:
    return [r for r in report.results if r.max_severity and r.max_severity.rank >= Severity.MEDIUM.rank]


def parse_verdict(raw: str) -> AiVerdict:
    """Strict: one JSON object, exactly the schema's keys. Markdown fences are tolerated, nothing else."""
    match = _FENCE.match(raw)
    text = match.group(1) if match else raw.strip()
    return AiVerdict.model_validate_json(text)


def triage_file(provider: Provider, result: FileResult, ctx: FileContext | None) -> AiTriage:
    prompt = build_prompt(result, ctx)
    user = prompt.user
    last_error = ""
    for attempt in range(2):
        try:
            raw = provider.complete(prompt.system, user, prompt.schema)
        except ProviderError as exc:
            return AiTriage(path=result.path, provider=provider.name, model=provider.model, error=str(exc))
        try:
            verdict = parse_verdict(raw)
        except (ValidationError, json.JSONDecodeError) as exc:
            last_error = _summarize(exc)
            if attempt == 0:
                user = (
                    f"{prompt.user}\n\nYour previous answer was rejected: {last_error}. "
                    "Reply again with only the JSON object."
                )
            continue
        return AiTriage(path=result.path, provider=provider.name, model=provider.model, verdict=verdict)
    return AiTriage(
        path=result.path,
        provider=provider.name,
        model=provider.model,
        error=f"invalid AI output after retry: {last_error}",
    )


def triage_report(provider: Provider, report: ScanReport) -> list[AiTriage]:
    targets = candidates(report)
    root = Path(report.root)
    base = root if root.is_dir() else root.parent
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL, thread_name_prefix="guardscan-ai") as pool:
        return list(pool.map(lambda r: triage_file(provider, r, _load(base, r)), targets))


def _load(base: Path, result: FileResult) -> FileContext | None:
    path = base / result.path
    try:
        if path.stat().st_size > MAX_READ_BYTES:
            return None
        with path.open("rb") as fh:  # read-only, same as Layer 1
            data = fh.read()
    except OSError:
        return None
    return FileContext(path=path, display=result.path, data=data)


def _summarize(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        return "; ".join(f"{'.'.join(map(str, e['loc'])) or 'root'}: {e['msg']}" for e in exc.errors()[:4])
    return str(exc)[:200]
