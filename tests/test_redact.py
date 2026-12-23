"""redact() masks every provider secret and quoted credential in arbitrary text (used by all outputs)."""

from __future__ import annotations

import pytest

from guardscan.redact import redact
from tests.threats import J

SECRETS = [
    J(["AKIA", "Q3ZL7RTW4PXN2M5K"]),
    J(["ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"]),
    J(["xoxb-", "1234567890-abcdefghij"]),
    J(["sk_live_", "a1B2c3D4e5F6g7H8i9J0k1L2"]),
    J(["AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"]),
    J(["sk-proj-", "a" * 20, "B" * 30]),
    J(["sk-ant-", "api03-", "c" * 48]),
    J(["https://discord.com/api/web", "hooks/123456789012345678/", "x" * 68]),
    J(["123456789", ":AA", "b" * 33]),
]


@pytest.mark.parametrize("secret", SECRETS, ids=[f"pattern{i}" for i in range(len(SECRETS))])
def test_secret_is_masked_in_free_text(secret: str) -> None:
    out = redact(f"config = {secret} # end")
    assert secret not in out and "[redacted" in out


def test_quoted_credential_assignment_is_masked() -> None:
    out = redact('db_password = "hunter2-correct-horse"')
    assert "hunter2-correct-horse" not in out and out.startswith('db_password = "hunt...[redacted')


def test_plain_text_untouched() -> None:
    text = "def main():\n    return compute(42)"
    assert redact(text) == text
