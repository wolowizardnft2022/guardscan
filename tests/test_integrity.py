"""T5.9 rule-pack integrity: bundled manifest, installed community pack digest, compiled-cache sidecar."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from guardscan import community, engine, integrity, yara_engine
from guardscan.cli import app
from guardscan.config import ScanConfig
from tests.test_community import PACK, _release, _zip


def test_committed_manifest_matches_the_bundled_rules() -> None:
    # Editing a bundled rule without `python -m guardscan.integrity` fails here (and so in CI).
    assert integrity.check_bundled(yara_engine.BUNDLED_DIR) == []
    manifest = (yara_engine.BUNDLED_DIR / integrity.MANIFEST_NAME).read_text(encoding="utf-8")
    assert manifest == integrity.build_manifest(yara_engine.BUNDLED_DIR)


@pytest.fixture
def rules_copy(tmp_path: Path) -> Path:
    copy = tmp_path / "yara"
    shutil.copytree(yara_engine.BUNDLED_DIR, copy)
    return copy


def test_modified_added_and_removed_bundled_files_are_reported(rules_copy: Path) -> None:
    keyloggers = rules_copy / "linux" / "keyloggers.yar"
    keyloggers.write_text(keyloggers.read_text(encoding="utf-8").replace("condition:", "condition:\n false and", 1))
    (rules_copy / "common" / "extra.yar").write_text("rule x { condition: true }", encoding="utf-8")
    (rules_copy / "common" / "miners.yar").unlink()
    assert integrity.check_bundled(rules_copy) == [
        "bundled rule file removed: common/miners.yar",
        "unexpected bundled rule file: common/extra.yar",
        "bundled rule file modified: linux/keyloggers.yar",
    ]
    (rules_copy / integrity.MANIFEST_NAME).unlink()
    assert "missing" in integrity.check_bundled(rules_copy)[0]


def test_crlf_checkout_is_not_tampering(rules_copy: Path) -> None:
    path = rules_copy / "common" / "loaders.yar"
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert integrity.check_bundled(rules_copy) == []


def test_tampered_bundled_rule_degrades_the_scan(
    rules_copy: Path, tmp_path: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.txt").write_text("hello", encoding="utf-8")
    path = rules_copy / "windows" / "keyloggers.yar"
    path.write_text(path.read_text(encoding="utf-8") + "\n// weakened\n", encoding="utf-8")
    monkeypatch.setattr(yara_engine, "BUNDLED_DIR", rules_copy)
    report = engine.run(ScanConfig(root=target, data_dir=data_dir, use_cache=False))
    assert report.degraded == ["rule integrity: bundled rule file modified: windows/keyloggers.yar"]


def test_community_pack_digest_recorded_and_checked(data_dir: Path) -> None:
    blob = _zip(PACK)
    manifest = community.update(data_dir, _release(blob, hashlib.sha256(blob).hexdigest()))
    folder = community.community_dir(data_dir)
    pack, meta = folder / community.PACK_FILE, folder / community.MANIFEST
    assert manifest.rules_sha256 == integrity.file_digest(pack)
    assert integrity.check_community(pack, meta) == ([], [])
    pack.write_text(pack.read_text(encoding="utf-8").replace("$a\n}", "false\n}", 1), encoding="utf-8")
    assert integrity.check_community(pack, meta) == (["community pack modified after install: yara-forge.yar"], [])
    runner = CliRunner()
    result = runner.invoke(app, ["rules", "verify", "--data-dir", str(data_dir)])
    assert result.exit_code == 3 and "TAMPERED  community pack modified" in result.output


def test_pack_installed_before_manifests_is_a_note_not_an_alarm(data_dir: Path) -> None:
    from tests.test_community import install

    install(data_dir)  # manifest without rules_sha256, as written before T5.9
    folder = community.community_dir(data_dir)
    problems, notes = integrity.check_community(folder / community.PACK_FILE, folder / community.MANIFEST)
    assert problems == [] and "rules update" in notes[0]


def test_corrupted_compiled_cache_is_rebuilt_not_loaded(data_dir: Path) -> None:
    blob = _zip(PACK)
    community.update(data_dir, _release(blob, hashlib.sha256(blob).hexdigest()))
    cache = data_dir / "cache"
    args = (data_dir / "rules" / "custom", community.community_dir(data_dir), cache)
    yara_engine.load_engine(*args)
    (compiled,) = cache.glob("rules-*.yarx")
    good = compiled.read_bytes()
    assert integrity.compiled_ok(compiled)
    compiled.write_bytes(good[: len(good) // 2] + bytes([good[len(good) // 2] ^ 0xFF]) + good[len(good) // 2 + 1 :])
    assert not integrity.compiled_ok(compiled)
    engine_ = yara_engine.load_engine(*args)
    assert engine_.available and compiled.read_bytes() == good and integrity.compiled_ok(compiled)
