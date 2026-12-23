# PROJECT MEMORY

## Decisions
- 2026-12-23 SPEC approved with defaults: XOR-obfuscated vault, node_modules/.venv scanned by default, remote AI only via explicit `--provider`, `--fail-on high`.
- 2026-12-23 [superseded by the M5 process-pool entry below] Threads (not processes) for the worker pool. yara-x does ~800 MB/s; the Python analyzers are GIL-bound, so threads give ~1x. That is acceptable: 1,000 files take 1.4 s. Revisit a process pool in M4 for large trees.
- 2026-12-23 Own Mach-O parser instead of macholib (macholib only opens filenames, which would mean a second read and no in-memory tests).
- 2026-12-23 CLI routing is done on argv in `GuardscanApp.__call__`, not via a Click group subclass. Tests drive the real entry point via `python -m guardscan` subprocesses, because typer's CliRunner bypasses `__call__`.
- 2026-12-23 evolve: the model returns a schema (strings + condition from an allow-listed grammar) and guardscan renders the YARA text itself. Injected text can't add imports, includes, global rules or meta.
- 2026-12-23 The gate runs as `python -m pytest` in a subprocess (isolated imports, no bytecode written into the package), not in-process `pytest.main`. Results are read from JUnit XML. When the static check fails, the dependent checks report SKIPPED.
- 2026-12-23 The clean corpus moved to `src/guardscan/gate/corpus_clean`, so the installed gate and the FP tests share one source. Detection-definition modules (analyzers/, rules/, binary/, host/, redact, yara_engine) are excluded from the gate's "own source" corpus because they contain indicator text by design.
- 2026-12-23 fix: the diff is matched against the same redacted/defused view the model saw. Context lines are copied from the real file, so secrets survive untouched, and added lines with a redaction placeholder are rejected.
- 2026-12-23 Found during M4: Layer 1 missed the classic PowerShell DownloadFile-to-%TEMP% + Start-Process dropper. Added GS-PS-013 (MEDIUM), GS-PS-014 (raw IP, HIGH) and GS-PS-015 (user temp dir, HIGH).
- 2026-12-23 AI output is advisory: stored in findings.ai_* and shown in a separate table; it never changes Layer 1 severity or the exit code, so a prompt-injected 'benign' can't hide a threat.
- 2026-12-23 DB: a single sqlite connection plus a lock, not per-thread connections plus a writer queue. The engine does one bulk cache read and one bulk write, so workers never touch SQLite. That is simpler and has no contention.
- 2026-12-23 Host findings are never cached. ADS/SUID/xattr changes do not change content or mtime, so they always re-run on a cache hit.
- 2026-12-23 Online hash lookups are limited to files that are flagged or binary (cap 200). Looking up every source file would burn API quota and leak a fingerprint of the codebase for no gain.
- 2026-12-23 Severity by capability correlation: single weak signals are at most LOW; combinations escalate.

- 2026-12-23 (M5) Processes replace threads for big scans (> 32 MB of uncached data). Measured on 300 real System32 DLLs: 12 threads = 1 thread (yara-x and the analyzers both hold the GIL). Each worker loads the compiled rules (~1 s), so small scans stay in-process. A broken pool falls back to in-process for the unfinished files.
- 2026-12-23 (M5, revised after real CI audits) A valid Authenticode/codesign signature softens capability heuristics to INFO: engines pe/macho/elf and guardscan's own behaviour YARA rules (engine `yara`, e.g. GS-WIN-021 on the Microsoft-signed Azure WaAppAgent.exe). Community malware-family rules (`yara-community`) and hash intel are never softened. Only a digest mismatch is GS-SIG-001 HIGH. Signatures are checked only when that can change a verdict, and only for real on-disk files.
- 2026-12-23 (M5) Windows capability YARA rules (GS-WIN-001/002/020/022) skip PE files: a DLL's string table naming APIs or registry paths is not intent, and PEs are judged by real import parsing. GS-WIN-024 needs the attack form (`delete shadows /all /quiet`), not the help text in vssadmin.exe.mui.
- 2026-12-23 (M5) `ANALYZERS_REVISION` in engine.py is part of the cache digest. Bump it whenever detection logic changes, or cached verdicts replay stale results.
- 2026-12-23 (M5) `deps` never sends packages whose source is not the public npm or PyPI registry. Internal package names are sensitive, and OSV can't know them anyway.
- 2026-12-23 (M5) `KNOWN_NOISY` in yara_engine.py disables community rules that were verified to hit legitimate software broadly. Each entry carries its evidence, and it applies to already-installed packs. First entry: CAPE_Hijackloaderstub, which matches every Squirrel.Windows launcher stub.
- 2026-12-23 (M5) GS-PER-003 asks whether an *unprivileged* user could plant the missing target. When elevated, the check runs while impersonating a restricted token with Administrators deny-only. As root on POSIX it uses owner and mode bits. Elevated CI runners otherwise flagged every missing target.

## Environment facts
- Dev box: Windows 11, uv 0.11 picked managed CPython 3.12.11 for the venv; Ollama 0.40 installed.
- yara-x 1.25: `Compiler.add_source(src, origin=)` keeps going after errors (broken rules are excluded, `errors()` lists them).

- 2026-12-23 (M5) Deobfuscation keeps a decoded layer only if it is an executable or code-like printable text. It does not cap the candidates per file: padding with 64 junk tokens would hide a payload. The cost is bounded by the 1 MB decoded budget and by cheap rejection instead.

- 2026-12-23 (M5) A rule-integrity mismatch degrades the scan but still loads the rules. Refusing to load would let an attacker who edits one file switch YARA off entirely. Extra or weakened rules are reported either way.

## Gotchas
- yara-x scanners are "unsendable". Thread-local scanners got freed on another thread by the Python 3.14 GC (RuntimeError in gc). Now a fresh scanner is created per call (~50 us).
- `Scanner.digest` and `YaraEngine.digest` were recomputed for every file. Caching them cut warm rescans by 30% on Windows and 9x on Linux.
- Git Bash on Windows reports stdin as a TTY that returns EOF. `typer.confirm` then raises Abort mid-loop, so `_confirm` maps Abort/EOF to "no".
- Local models often get unified-diff hunks slightly wrong (e.g. removing a line that does not exist). The strict matcher rejects them, and the retry message names the exact mismatching line, which fixed the retries.
- WSL wipes /tmp between `wsl.exe` calls. Do the whole Linux test run in one call. For deps without pip: `uv pip install --target DIR --python-platform x86_64-manylinux_2_28 --python-version 3.14`.
- tar in Git Bash treats `C:/...` as host:path; use `--force-local`.
- Ollama /api/tags lists `:cloud` models next to local ones. Auto-picking one would silently send code off-machine, so they are filtered out.
- Thinking models (qwen3.5, gemma4) are much slower unless the request sets `think: false`. A schema-constrained answer doesn't need the trace.
- `redact()` had a latent TypeError (mask() called with 2 args) that only fired when a Telegram-style token appeared in text sent to the AI. Found by the live run; now covered by tests/test_redact.py.
- `\b` before `password` doesn't match `db_password` (underscore is a word char), so the regex now uses `\w*?` as a prefix.
- Windows: CPython's `open()` omits FILE_SHARE_DELETE, so any open handle blocks `unlink`. Quarantine rolls back the vault copy in that case (tested).
- Windows refuses to delete read-only files: clear the attribute before unlinking vault blobs or originals.
- Rich folds long paths across table rows; CLI tests must not grep for long paths in table output.
- typer 0.29 vendors click (`typer._click`): `import click` fails and TyperGroup is not a click.Group. Don't subclass group internals.
- Windows `DirEntry.stat()` returns st_ino=0, which silently broke symlink-loop detection. Use `Path.stat()` for directory identity.
- Clean-corpus FP found: stdlib subprocess.py does `getattr(builtins, name)`. GS-PY-004 now requires an obfuscated name (decoded, reversed or concatenated).
- Python heredocs piped through Git Bash mangle non-ASCII ("…") in replace strings; use the Edit tool for those. All user-facing output is now ASCII-safe.
- Entropy via 256x `bytes.count` was 4.5x slower than `collections.Counter`.
- A positional PATH on a Click group callback swallows subcommand names → DefaultGroup inserts `scan`.
- `os.listxattr` does not exist on macOS → ctypes libc.
- Real threat strings in repo fixtures get eaten by Windows Defender → build them at test time.
- pefile `PE.close()` runs a full `gc.collect()` on every call: 17% of scan time on real DLLs. Not needed with `data=`.
- Real System32 false positives came from guardscan's own rules, not YARA Forge (0 community hits at MEDIUM+).
- PDF /Launch: HP manuals write `/F(...)` before `/S/Launch` and target e-mail addresses or URLs (78 real files). Grade by target.
- olevba's "Hex Strings", "Register" etc. fire on ordinary spreadsheets (Office SOLVSAMP.XLS, CUDA calculator), and its AutoExec list includes control events (`_Click`) that need a user action.
- `dedupe` once keyed on (line, offset, category) without `member`, so identical lines in two archive members collapsed into one finding. Fixed; test in test_archive.py.
- `ruff format` rewrites code between scripted string-replace edits; re-read before a second replace, or the replace silently misses.

- OSV `MAL-*` ids miss the famous incidents. event-stream and ua-parser-js are GHSA records with CWE-506; ctx has only the summary "Embedded Malicious Code in ctx". The PYSEC record for ctx is not aliased to its GHSA, so it shows as a separate MEDIUM.
- `str.lstrip("./")` strips characters, not a prefix (`.github` → `github`).

- On Windows, `os.access(dir, W_OK)` checks only the read-only attribute: it calls System32 writable. Use CreateFileW(FILE_ADD_FILE, BACKUP_SEMANTICS); `persistence.dir_writable` does that.
- Task Scheduler `<Command>` can contain the arguments too (Adobe). Quote it only when the whole value ends in an executable extension.
- `*.lnk.disabled` files in Startup never run (no handler), so they are listed as disabled.
- Service ImagePath may omit `.exe` (`System32\\ibtsiva`); CreateProcess appends it.

- Capability-string YARA rules must skip compiled binaries. Ubuntu's Go `snap-bootstrap` contains /dev/input + network strings (GS-LIN-001).
- GS-HOST-010 (SUID) claimed "outside system directories" but never checked. `/bin/mount` was flagged on Ubuntu runners.
- GitHub's Windows runners run elevated; tests about permissions must not assume a normal user.
- `os.urandom` test data can start with a real file signature (gzip is 2 bytes): use a fixed seed.

- Python `re` patterns that start with a lookbehind or a group cannot skip ahead: the first deobf patterns ran at 3 MB/s. With a literal first character they are 30-100x faster. A forward `search()` bounded at +1 MB after a failed hint cost 5 s on large minified JS.
- Windows Defender AMSI blocks a PowerShell *script* that contains download-cradle text, even one that only builds a string. Generate such test fixtures in Python; never work around AMSI.

- macOS: `codesign --verify` puts the reason first and "In architecture: arm64e" last, so parse all of stderr. Apple ships arm64e slices, not arm64: ask `lipo -archs` before thinning.

- abuse.ch retired `bazaar.abuse.ch/export/...` on 2026-10-21 (HTTP 410). Exports are now at `mb-api.abuse.ch/v2/files/exports/<Auth-Key>/recent.csv`, with the key in the path, so never log that URL. The `get_info` API (v1, `Auth-Key` header) is unchanged.
- The user's MalwareBazaar key is stored in the Windows *user* environment (`GUARDSCAN_MB_KEY`). Processes started before it was set (this Bash session) need it read from the registry.

## Open threads
- Acrobat's own PDFs (Dynamic stamps, PDFSigQFormalRep) still show GS-PDF-001 HIGH: they really run JS on open. 2 files; accepted.
