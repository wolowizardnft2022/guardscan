"""Rule listing, validation (compile, meta, unique ids) and enable/disable."""

from __future__ import annotations

from pathlib import Path

import pytest

from guardscan import rules_admin
from guardscan.db import Database

GOOD = (
    'rule my_marker {\n  meta:\n    id = "CUSTOM-001"\n    severity = "low"\n    category = "test"\n'
    '    description = "marker"\n    action = "none"\n    platform = "any"\n'
    '  strings:\n    $a = "zz-custom-marker"\n  condition:\n    $a\n}\n'
)


def test_list_includes_yara_and_analyzer_rules(data_dir: Path) -> None:
    (data_dir / "rules" / "custom" / "mine.yar").write_text(GOOD)
    infos = {i.rule_id: i for i in rules_admin.list_rules(data_dir)}
    assert infos["GS-COM-001"].engine == "yara" and infos["GS-COM-001"].origin == "bundled"
    assert infos["GS-PS-002"].engine == "powershell"
    assert infos["CUSTOM-001"].origin == "custom"


def test_check_flags_bad_rules(data_dir: Path) -> None:
    custom = data_dir / "rules" / "custom"
    (custom / "good.yar").write_text(GOOD)
    (custom / "nometa.yar").write_text('rule bare { strings: $a = "abcd" condition: $a }')
    (custom / "broken.yar").write_text("rule broken { condition: nope }")
    (custom / "z_dup.yar").write_text(GOOD.replace("my_marker", "other").replace("zz-custom", "yy-custom"))
    (data_dir / "rules" / "staging" / "draft.yar").write_text(GOOD.replace("CUSTOM-001", "DRAFT-1"))
    checks = {c.file: c for c in rules_admin.check_rules(data_dir, include_staging=True)}
    assert all(c.ok for name, c in checks.items() if name not in {"nometa.yar", "broken.yar", "z_dup.yar"})
    assert "missing meta" in checks["nometa.yar"].problems[0]
    assert "compile error" in checks["broken.yar"].problems[0]
    assert any("already used" in p for p in checks["z_dup.yar"].problems)
    assert checks["draft.yar"].origin == "staging"


def test_enable_disable_round_trip(data_dir: Path) -> None:
    (data_dir / "rules" / "custom" / "mine.yar").write_text(GOOD)
    db = Database(data_dir / "guardscan.db")
    try:
        moved = rules_admin.set_enabled(db, data_dir, "mine", enabled=False)
        assert moved.parent.name == "disabled"
        with pytest.raises(FileNotFoundError):
            rules_admin.set_enabled(db, data_dir, "mine", enabled=False)
        assert rules_admin.set_enabled(db, data_dir, "mine.yar", enabled=True).parent.name == "custom"
        events = db._query("SELECT action FROM rule_events ORDER BY id")
        assert [e[0] for e in events] == ["disable", "enable"]
    finally:
        db.close()
