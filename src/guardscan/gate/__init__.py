"""Run the packaged rule gate (pytest) against one staged rule file in a fresh interpreter."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from guardscan.gate.checks import ENV_CUSTOM, ENV_RULE, ENV_TARGETS, Target, dump_targets

GATE_TESTS = Path(__file__).resolve().parent / "test_rule_gate.py"
GATE_TIMEOUT_S = 300


@dataclass(frozen=True)
class GateCheck:
    name: str
    outcome: str  # passed | failed | skipped
    detail: str = ""


@dataclass
class GateResult:
    checks: list[GateCheck] = field(default_factory=list)
    error: str | None = None

    @property
    def passed(self) -> bool:
        return self.error is None and bool(self.checks) and all(c.outcome != "failed" for c in self.checks)


def run_gate(rule_file: Path, targets: list[Target], custom_dir: Path | None) -> GateResult:
    with tempfile.TemporaryDirectory(prefix="guardscan-gate-") as tmp:
        work = Path(tmp)
        (work / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")  # isolate from any project config
        manifest = work / "targets.json"
        dump_targets(targets, manifest)
        junit = work / "gate.xml"
        env = os.environ | {
            ENV_RULE: str(rule_file),
            ENV_TARGETS: str(manifest),
            "PYTHONDONTWRITEBYTECODE": "1",  # never write into the installed package
        }
        if custom_dir is not None:
            env[ENV_CUSTOM] = str(custom_dir)
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            str(GATE_TESTS),
            "-q",
            "-p",
            "no:cacheprovider",
            "--import-mode=importlib",
            "-c",
            str(work / "pytest.ini"),
            "--rootdir",
            str(work),
            f"--junitxml={junit}",
            "-o",
            "junit_family=xunit1",
        ]
        try:
            proc = subprocess.run(
                cmd, cwd=work, env=env, capture_output=True, text=True, timeout=GATE_TIMEOUT_S, check=False
            )
        except subprocess.TimeoutExpired:
            return GateResult(error=f"gate timed out after {GATE_TIMEOUT_S}s")
        if not junit.is_file():
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-5:]
            return GateResult(error="gate did not run: " + " | ".join(tail))
        return GateResult(checks=_parse_junit(junit))


def _parse_junit(path: Path) -> list[GateCheck]:
    checks = []
    for case in ET.parse(path).getroot().iter("testcase"):
        name = case.get("name", "?").removeprefix("test_")
        outcome, detail = "passed", ""
        for tag in ("failure", "error"):
            node = case.find(tag)
            if node is not None:
                outcome, detail = "failed", _first_line(node.get("message") or node.text or "")
        skipped = case.find("skipped")
        if skipped is not None:
            outcome, detail = "skipped", _first_line(skipped.get("message") or "")
        checks.append(GateCheck(name, outcome, detail))
    return checks


def _first_line(text: str) -> str:
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line.removeprefix("AssertionError: ").removeprefix("Failed: ")[:400]
