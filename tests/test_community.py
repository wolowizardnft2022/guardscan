"""Community pack: install layout, local FP disabling, score mapping, compiled cache, refusing unverified packs.

The live download itself is verified by running `guardscan rules update` against GitHub (see TASKS T5.1);
these tests cover the offline logic.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from guardscan import community
from guardscan.models import Severity
from guardscan.yara_engine import community_severity
from tests.conftest import scan

PACK = """
rule Stage2_Marker : FILE {
  meta:
    description = "Test marker family"
    author = "guardscan tests"
    score = 80
  strings:
    $a = "zq-stage2-family-marker"
  condition:
    $a
}
rule Noisy_Rule : FILE {
  meta:
    description = "Matches clean code"
    author = "guardscan tests"
    score = 75
  strings:
    $a = "import "
  condition:
    $a
}
"""


def install(data_dir: Path, text: str = PACK) -> community.Manifest:
    folder = community.community_dir(data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / community.PACK_FILE).write_text(text, encoding="utf-8")
    manifest = community.Manifest("test", "core", "t", "u", "0" * 64, "now", 2, community.fp_gate(text))
    (folder / community.MANIFEST).write_text(json.dumps(manifest.__dict__), encoding="utf-8")
    return manifest


def test_fp_gate_disables_noisy_rules_and_hits_are_reported(tmp_path: Path, data_dir: Path) -> None:
    manifest = install(data_dir)
    assert set(manifest.disabled) == {"Noisy_Rule"}
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.txt").write_text("payload zq-stage2-family-marker\n")
    (root / "b.py").write_text("import os\n")
    report = scan(root, data_dir)
    hits = [(f.path, f.rule_id, f.severity) for f in report.findings()]
    assert hits == [("a.txt", "YF-Stage2_Marker", Severity.HIGH)]
    assert (data_dir / "cache").is_dir() and list((data_dir / "cache").glob("rules-*.yarx"))
    again = scan(root, data_dir)  # served from the compiled-rules cache
    assert [(f.path, f.rule_id) for f in again.findings()] == [("a.txt", "YF-Stage2_Marker")]


def test_pack_change_invalidates_file_cache(tmp_path: Path, data_dir: Path) -> None:
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.txt").write_text("payload zq-stage2-family-marker\n")
    assert scan(root, data_dir).findings() == []
    install(data_dir)
    assert [f.rule_id for f in scan(root, data_dir).findings()] == ["YF-Stage2_Marker"]


@pytest.mark.parametrize(
    ("score", "sev"), [(95, "critical"), (80, "high"), (75, "high"), (70, "medium"), (40, "low"), ("x", "medium")]
)
def test_score_mapping(score: object, sev: str) -> None:
    assert community_severity(score).value == sev


def _release(blob: bytes, digest: str | None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            asset = {"name": "yara-forge-rules-core.zip", "size": len(blob), "browser_download_url": "https://x/p.zip"}
            if digest is not None:
                asset["digest"] = f"sha256:{digest}"
            return httpx.Response(200, json={"tag_name": "t1", "assets": [asset]})
        return httpx.Response(200, content=blob)

    return httpx.Client(transport=httpx.MockTransport(handler))


def _zip(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("packages/core/yara-rules-core.yar", text)
    return buf.getvalue()


def test_update_refuses_unverified_or_tampered_packs(data_dir: Path) -> None:
    blob = _zip(PACK)
    with pytest.raises(community.CommunityError, match="does not publish a SHA-256"):
        community.update(data_dir, _release(blob, None))
    with pytest.raises(community.CommunityError, match="mismatch"):
        community.update(data_dir, _release(blob, "a" * 64))
    with pytest.raises(community.CommunityError, match="include"):
        evil = _zip('include "C:/secrets.yar"\n' + PACK)
        community.update(data_dir, _release(evil, hashlib.sha256(evil).hexdigest()))
    assert not (community.community_dir(data_dir) / community.PACK_FILE).exists(), "nothing installed on failure"
    manifest = community.update(data_dir, _release(blob, hashlib.sha256(blob).hexdigest()))
    assert manifest.rule_count == 2 and set(manifest.disabled) == {"Noisy_Rule"}
    assert community.remove(data_dir) and not community.remove(data_dir)
