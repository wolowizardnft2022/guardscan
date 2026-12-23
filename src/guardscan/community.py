"""Community YARA pack (YARA Forge): download, verify, false-positive gate, manifest.

The pack is fetched at runtime into the user data dir (never vendored). Each rule keeps its upstream licence
metadata. Rules that match anything in the clean corpus are disabled locally and listed in the manifest.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

from guardscan import integrity
from guardscan.gate.corpus import clean_files
from guardscan.yara_engine import COMMUNITY_FILE as PACK_FILE
from guardscan.yara_engine import KNOWN_NOISY, yara_x

RELEASE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
PACKS = ("core", "extended", "full")
MANIFEST = "manifest.json"
MAX_DOWNLOAD = 64 * 1024 * 1024
_RULE_HEAD = re.compile(r"^(?:private\s+|global\s+)*rule\s+(\w+)", re.MULTILINE)


class CommunityError(Exception):
    """Download, verification or compilation of the community pack failed; nothing was changed."""


@dataclass
class Manifest:
    source: str
    pack: str
    release: str
    url: str
    sha256: str
    fetched_at: str
    rule_count: int
    disabled: dict[str, str] = field(default_factory=dict)  # rule identifier -> reason
    rules_sha256: str = ""  # of the installed .yar text (CRLF->LF), checked on every load (integrity.check_community)

    @classmethod
    def load(cls, folder: Path) -> Manifest | None:
        try:
            return cls(**json.loads((folder / MANIFEST).read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return None


def community_dir(data_dir: Path) -> Path:
    return data_dir / "rules" / "community"


def update(data_dir: Path, client: httpx.Client, pack: str = "core") -> Manifest:
    """Fetch the latest release, verify its published SHA-256, compile, FP-gate, then install atomically."""
    if pack not in PACKS:
        raise CommunityError(f"unknown pack {pack!r} (choose {', '.join(PACKS)})")
    if yara_x is None:
        raise CommunityError("yara-x is not installed")
    try:
        release = client.get(RELEASE_API, timeout=30).raise_for_status().json()
    except (httpx.HTTPError, ValueError) as exc:
        raise CommunityError(f"cannot read the YARA Forge release list: {exc}") from exc
    name = f"yara-forge-rules-{pack}.zip"
    asset = next((a for a in release.get("assets", []) if a.get("name") == name), None)
    if asset is None:
        raise CommunityError(f"release {release.get('tag_name')} has no {name}")
    expected = str(asset.get("digest") or "").removeprefix("sha256:")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise CommunityError("the release does not publish a SHA-256 digest for the pack; refusing unverified rules")
    if int(asset.get("size") or 0) > MAX_DOWNLOAD:
        raise CommunityError("pack is unexpectedly large; refusing")
    try:
        blob = client.get(asset["browser_download_url"], timeout=120, follow_redirects=True).raise_for_status().content
    except httpx.HTTPError as exc:
        raise CommunityError(f"download failed: {exc}") from exc
    actual = hashlib.sha256(blob).hexdigest()
    if actual != expected:
        raise CommunityError(f"SHA-256 mismatch: published {expected[:16]}..., downloaded {actual[:16]}...")
    text = _extract(blob)
    count = len(_RULE_HEAD.findall(text))
    _compile(text)
    disabled = fp_gate(text) | {k: v for k, v in KNOWN_NOISY.items() if re.search(rf"\brule\s+{k}\b", text)}
    manifest = Manifest(
        source="YARA Forge (https://github.com/YARAHQ/yara-forge); per-rule licences in each rule's meta",
        pack=pack,
        release=str(release.get("tag_name")),
        url=str(asset["browser_download_url"]),
        sha256=actual,
        fetched_at=datetime.now(UTC).isoformat(timespec="seconds"),
        rule_count=count,
        disabled=disabled,
        rules_sha256=integrity.text_digest(text),
    )
    folder = community_dir(data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / (PACK_FILE + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(folder / PACK_FILE)
    (folder / MANIFEST).write_text(json.dumps(asdict(manifest), indent=1), encoding="utf-8")
    return manifest


def remove(data_dir: Path) -> bool:
    folder = community_dir(data_dir)
    found = False
    for name in (PACK_FILE, MANIFEST):
        path = folder / name
        if path.exists():
            path.unlink()
            found = True
    return found


def fp_gate(text: str) -> dict[str, str]:
    """Rules matching any clean-corpus file are disabled locally (identifier -> which clean file)."""
    rules = _compile(text)
    disabled: dict[str, str] = {}
    for group, path in clean_files():
        scanner = yara_x.Scanner(rules)
        scanner.set_timeout(10)
        try:
            matched = scanner.scan(path.read_bytes()).matching_rules
        except (yara_x.ScanError, yara_x.TimeoutError, OSError):
            continue
        for rule in matched:
            disabled.setdefault(rule.identifier, f"matched clean file {group}/{path.name}")
    return disabled


def _extract(blob: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = [m for m in archive.infolist() if m.filename.endswith(".yar") and not m.is_dir()]
            if len(members) != 1 or members[0].file_size > MAX_DOWNLOAD * 4:
                raise CommunityError("unexpected pack layout")
            return archive.read(members[0]).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError) as exc:
        raise CommunityError(f"pack is not a valid zip of UTF-8 rules: {exc}") from exc


def _compile(text: str):
    if re.search(r"^\s*include\s+\"", text, re.MULTILINE):
        raise CommunityError("pack contains include directives; refusing")
    try:
        compiler = yara_x.Compiler()
        compiler.add_source(text, origin="yara-forge")
        return compiler.build()
    except yara_x.CompileError as exc:
        raise CommunityError(f"pack does not compile with yara-x: {str(exc)[:300]}") from exc
