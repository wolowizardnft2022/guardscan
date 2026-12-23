# guardscan

Fast, static, **read-only** malware and risky-code scanner for Windows, macOS and Linux.
Type `guardscan` in any folder to scan it.

```bash
uv tool install .        # or: pipx install .   /   pip install -e .
guardscan                # scan the current folder
guardscan path/to/dir --fail-on medium --min-severity medium
guardscan . --json > report.json      # machine-readable; --out report.html for a shareable report
guardscan . --online-hash             # SHA-256-only lookups (GUARDSCAN_MB_KEY / VT_API_KEY)
guardscan . --quarantine              # offer to quarantine files at/above --fail-on
guardscan . --ai                      # advisory AI triage of MEDIUM+ files with a local Ollama model
guardscan . --ai --provider anthropic # remote, explicit opt-in only (ANTHROPIC_API_KEY); redacted excerpts

guardscan quarantine suspicious.exe   # vault: obfuscated, read-only, restorable
guardscan vault list
guardscan restore 3
guardscan history [--show ID]
guardscan rules list | test | disable NAME | enable NAME | import-hashes feed.csv
guardscan rules update [--pack core|extended|full] [--remove]   # YARA Forge community pack, sha256-verified
guardscan rules verify                                          # bundled + community rules vs their SHA-256 manifests
guardscan rules update --feeds                                  # MalwareBazaar last-48h SHA-256s -> known-bad (GUARDSCAN_MB_KEY)
guardscan deps [PATH]                 # lockfiles vs OSV.dev: malicious packages + known vulns (name+version only)
guardscan host [--all] [--json]       # read-only autostart/persistence audit; scans what every entry runs

guardscan evolve                      # AI drafts YARA rules for AI-confirmed samples -> rule gate -> you confirm
guardscan evolve --draft my.yar --target sample.ps1   # gate a hand-written rule the same way
guardscan fix loader.py               # AI patch for a SOURCE file: diff + re-scan delta, backup, asks before writing
```

Unchanged files are served from a SQLite cache (`--no-cache` forces a rescan).

Layer 1 runs locally and never executes, imports or modifies what it scans:
YARA-X rules (common/Windows/macOS/Linux), a Python `ast` analyzer, script analyzers (JS/TS, package.json,
PowerShell, batch, VBS, shell, AppleScript, HTML), secret detection (always redacted), PE/ELF/Mach-O
inspection, entropy, masquerading filenames, and host extras (NTFS ADS, SUID, xattrs). Archives (zip/jar/docx,
tar, gz/bz2/xz) are scanned in memory, nested up to 3 deep, with zip-bomb, zip-slip and encrypted-executable checks.
Office files get VBA/XLM macro, DDE, remote-template and embedded-object analysis (oletools). PDFs get
JavaScript/OpenAction/Launch/EmbeddedFile analysis. Encoded payloads in scripts are decoded in memory and
never run: base64 (incl. PowerShell `-EncodedCommand`), hex, `\x`/`%` escapes, char codes (`String.fromCharCode`,
`[char]`, `Chr()`) and gzip/zlib/deflate, up to 5 layers and 1 MB. Each layer is re-scanned and the decode chain
(e.g. `base64>utf-16>base64>deflate`) is shown in the finding. On Windows, Authenticode (embedded or catalog) is verified
offline: a valid signature turns import/entropy heuristics into INFO, and a broken signature is HIGH.
`rules update` adds the YARA Forge community pack (GPL-3.0, fetched at runtime and never bundled). Rules that hit the
clean corpus are disabled automatically.

Exit codes: `0` nothing at/above `--fail-on` · `1` findings · `2` usage error · `3` degraded scan (YARA unavailable).

Data lives in the OS user-data dir (override with `GUARDSCAN_HOME` or `--data-dir`); custom rules go in
`<data>/rules/custom/*.yar`. Ignore paths with `--exclude GLOB` or a `.guardscanignore` file.

See `SPEC.md` for the design and `docs/TASKS.md` for status.

**AI safety.** AI output is advisory and never changes Layer 1 results or exit codes. `evolve` only writes to
`<data>/rules/staging/`; a rule is activated only after the packaged rule gate passes (compiles cleanly, specific
strings, matches its samples, zero hits on a clean corpus, fast) **and** you confirm. `fix` refuses binaries, applies
the model's diff only if it matches the file exactly, re-scans the result in memory, and writes nothing without an
explicit "y" (there is no `--yes`). Secrets are redacted before anything reaches a model.

## Development

```bash
uv sync
uv run ruff check src tests && uv run ruff format --check src tests
uv run pytest              # unit + integration (POSIX-only tests run on Linux/macOS)
uv run pytest -m bench -s  # 1,000-file benchmark
```

CI (`.github/workflows/ci.yml`) runs lint, tests, the benchmark and smoke scans on Windows, macOS and Linux with
Python 3.12 and 3.14.
