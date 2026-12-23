"""Rule gate: a staged YARA rule must pass every test here before `guardscan evolve` may activate it.

Run by guardscan in a fresh interpreter with GUARDSCAN_STAGED_RULE (and optionally GUARDSCAN_GATE_TARGETS /
GUARDSCAN_GATE_CUSTOM_DIR) set. Samples are only read, never executed; vault copies are decoded in memory.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from guardscan.gate.checks import ENV_CUSTOM, ENV_RULE, load_targets, static_problems
from guardscan.gate.corpus import clean_files
from guardscan.yara_engine import collect_sources, yara_x

MAX_MS_PER_FILE = 50.0
RULE_PATH = Path(os.environ.get(ENV_RULE, ""))
CUSTOM_DIR = Path(os.environ[ENV_CUSTOM]) if os.environ.get(ENV_CUSTOM) else None
pytestmark = pytest.mark.skipif(not RULE_PATH.is_file(), reason=f"{ENV_RULE} not set")


@pytest.fixture(scope="module")
def rule_text() -> str:
    return RULE_PATH.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def staged_rules(rule_text: str):
    if yara_x is None or static_problems(rule_text, CUSTOM_DIR):
        pytest.skip("not run: the static check failed")
    compiler = yara_x.Compiler()
    compiler.add_source(rule_text, origin=str(RULE_PATH))
    return compiler.build()


def test_static_compile_meta_unique_atoms(rule_text: str) -> None:
    problems = static_problems(rule_text, CUSTOM_DIR)
    assert not problems, "; ".join(problems)


def test_matches_every_target_sample(staged_rules) -> None:
    targets = load_targets()
    if not targets:
        pytest.skip("no target samples given")
    missed = [
        t.path or t.sha256[:16] for t in targets if not yara_x.Scanner(staged_rules).scan(t.read()).matching_rules
    ]
    assert not missed, f"rule does not match its own samples: {missed}"


def test_no_matches_on_clean_corpus(staged_rules) -> None:
    scanner = yara_x.Scanner(staged_rules)
    hits = []
    for group, path in clean_files():
        matched = scanner.scan(path.read_bytes()).matching_rules
        if matched:
            hits.append(f"{group}/{path.name} ({', '.join(r.identifier for r in matched)})")
    assert not hits, f"false positives on clean code: {hits[:10]}"


def test_fast_enough(staged_rules) -> None:
    scanner = yara_x.Scanner(staged_rules)
    files = [path.read_bytes() for _, path in clean_files()]
    scanner.scan(files[0])  # warm-up
    worst = 0.0
    for data in files:
        start = time.perf_counter()
        scanner.scan(data)
        worst = max(worst, (time.perf_counter() - start) * 1000)
    assert worst <= MAX_MS_PER_FILE, f"slowest clean file took {worst:.1f} ms (limit {MAX_MS_PER_FILE:g} ms)"


def test_compiles_with_active_rules(rule_text: str) -> None:
    compiler = yara_x.Compiler()
    for src in collect_sources(CUSTOM_DIR):
        compiler.new_namespace(src.namespace)
        compiler.add_source(src.text, origin=str(src.path))
    compiler.new_namespace("staged_candidate")
    compiler.add_source(rule_text, origin=str(RULE_PATH))
    compiler.build()
