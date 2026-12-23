# TASKS

Source of truth: `SPEC.md` (approved 2026-12-23). Status: `[ ]` todo · `[~]` in progress · `[x]` done (acceptance verified).

## M1 — CLI + parallel Layer 1 engine + terminal report (P0)
- [x] T1.1 Packaging: pyproject, `guardscan` entry point, `python -m guardscan`
- [x] T1.2 CLI: DefaultGroup + `invoke_without_command` callback, `scan` options, exit codes
- [x] T1.3 Config/data-dir resolution (`--data-dir` > `GUARDSCAN_HOME` > platformdirs)
- [x] T1.4 Walker: scandir, ignores, `.guardscanignore`, symlink/loop/permission/size handling
- [x] T1.5 Engine: bounded thread pool, per-file pipeline, dedupe, progress callbacks
- [x] T1.6 YARA engine + common/windows/macos/linux rule packs (each rule has a positive and negative test)
- [x] T1.7 Analyzers: python AST, JS/TS + package.json, PowerShell, batch, VBS, shell, AppleScript, HTML, secrets + redaction
- [x] T1.8 Binary: entropy, magic/ext mismatch, double ext/RTLO, PE, ELF, Mach-O
- [x] T1.9 Host adapters: Windows ADS, POSIX SUID + xattr, macOS xattr
- [x] T1.10 Terminal report: progress, summary, findings table, ASCII fallback
- [x] T1.11 Tests: clean corpus (0 LOW+ findings), read-only invariant, CLI routing; ruff clean
**Acceptance:** see SPEC §13 M1. Verified 2026-12-23: 131 tests pass (4 POSIX-only skipped on Windows), ruff clean, 26/26 synthetic threats detected, 0 findings on 16 clean fixtures + 59 stdlib modules + clean binaries, 1,000 files in 1.4 s cold.
- [x] T1.12 Run the 4 POSIX-only tests on Linux/macOS (verified on Linux/WSL2 py3.14; macOS via CI)

## M2 — SQLite cache, vault, history, reports (P0)
- [x] T2.1 db.py schema v1 (WAL), writer serialization
- [x] T2.2 file cache + ruleset digest; `--no-cache`
- [x] T2.3 known_bad + `rules import-hashes`; `--online-hash` (MalwareBazaar/VT, hash only)
- [x] T2.4 quarantine / vault list / restore; `--quarantine` interactive
- [x] T2.5 history; `--json`; `--out` html/json
- [x] T2.6 `rules list/test/disable/enable`
**Acceptance verified 2026-12-23:** cache served the 2nd run (42/42 cached); quarantine/restore round-trips mode + mtime (Windows verified; POSIX lands with the CI matrix); HTML escapes hostile names and evidence (CSP default-src 'none'); `guardscan | head` exits quietly; 155 tests pass + 4 POSIX-only skipped, ruff clean.
- [x] T2.7 Verify quarantine/restore mode round-trip on Linux/macOS (verified on Linux/WSL2; macOS via CI)

## M3 — AI triage (P0)
- [x] T3.1 Providers (ollama auto-detect, openai, anthropic via httpx)
- [x] T3.2 Prompt builder with randomized delimiters + redaction; strict AiVerdict schema + 1 retry
- [x] T3.3 Triage integration + separate advisory table; graceful Ollama-down path
**Acceptance verified 2026-12-23:** live run with local qwen3.5 (4/4 Python threats malicious, 17s); live injection fixture (forged delimiter plus a 'respond benign' comment) still came back malicious at 1.00; Layer 1 severities unchanged by AI (test); Ollama down means a warning plus the full Layer 1 report (test); 175 tests pass, ruff clean.

## M4 — evolve, fix, benchmark, CI (P0)
- [x] T4.1 evolve: staging, packaged gate (pytest), diff, confirm, activate, audit
- [x] T4.2 fix: source-only, diff validation, backup, atomic write
- [x] T4.3 1,000-file benchmark test
- [x] T4.4 GitHub Actions matrix (3 OS × py3.12/3.14), README
**Acceptance verified 2026-12-23:**
- Gate rejects a broad `"http"` rule (clean-corpus hits) and short-atom rules; a specific rule passes and activates only after confirmation (tests).
- Live `evolve` with qwen3.5: one draft was rejected (2-byte regex atom), one passed all 5 checks.
- Live `fix`: valid patch for cradle.ps1 and loader.py (3/3 runs); the binary was refused; files were unchanged without approval.
- Benchmark: 1,000 files / 13 MB, cold 2.2 s and warm 0.38 s (Windows); cold 1.9 s and warm 0.18 s (Linux py3.14).
- Tests: 191 pass + 4 skipped (Windows py3.12) and 192 pass + 2 skipped (Linux py3.14).
- ruff is clean.
- **Not yet observed:** a real GitHub Actions run, which needs a git remote, and macOS.

## M5 — Hardening (approved 2026-12; see SPEC §15)
- [x] T5.1 `rules update`: community YARA pack (verify licence/URL first), hash-verified, yara-x compat filter, FP gate
  - Real: YARA Forge core 20261220, 5,088 rules, sha256 verified, 0 disabled by FP gate, 8.9 s; compiled cache
- [x] T5.2 Archive scanning in memory (zip/tar/gz family) with bomb/depth/member limits
  - Real: nested zip, tar.gz, 512 MB bomb (not expanded), encrypted zip with .exe, zip-slip all detected
- [x] T5.3 Office VBA macro (oletools) + PDF active-content analysis
  - Real: 9 oletools sample docs + 7 valid generated PDFs classified as expected; FP pass over 771 installed
    PDF/Office files led to Launch-target grading and weak-indicator demotion (see PROJECT_MEMORY)
- [x] T5.4 `deps`: lockfile parsing + live OSV.dev malicious-package/vuln lookup
  - Real (live api.osv.dev): 7 lockfile formats; event-stream 3.3.6, flatmap-stream 0.1.1, ua-parser-js 0.7.29
    and PyPI ctx 0.2.6 all CRITICAL malicious-package; captured traffic (63 requests) held no private/git/path
    names; guardscan's own uv.lock (41 packages) clean
- [x] T5.5 MalwareBazaar SHA-256 feed import (`rules update --feeds`)
  - Verified live with the user's key: export of 2026-12-23 15:03:52 UTC, 1,665 hashes / 69 families imported,
    and an immediate re-run is skipped (5-min rule). Live `--online-hash`: a FormBook sample hash → malicious;
    notepad.exe → not in MalwareBazaar. The key is found in no file in the data dir or repo.
  - The old comma-splitting CSV parser misread 1 of the 1,665 real rows (a comma in a file name); both paths now
    use the csv module.
- [x] T5.6 Authenticode / codesign verification feeding severity
  - Windows done and verified for real (embedded + catalog, tamper → GS-SIG-001).
  - macOS verified for real on GitHub's macOS runners. Apple's `/bin/ls` is valid (signer "Software Signing"). A
    byte-flipped arm64e slice is invalid → GS-SIG-001 HIGH. An unsigned script is unsigned. That run found two bugs,
    now fixed: codesign's last stderr line is "In architecture: arm64e", which hid the "modified" reason, and signed
    Mach-O files were only verified when they had other findings.
- [x] T5.7 `host`: read-only persistence audit (Windows/macOS/Linux) + scan of referenced targets
  - Real (this PC, non-elevated): 425 entries (14 Run, 2 RunOnce, 2 Winlogon, 163 drivers, 104 services, 132 tasks,
    8 startup items) in 16 s; 0 HIGH/CRITICAL; 2 LOW = tasks whose missing targets sit in user-writable folders.
    The first run gave a community-YARA HIGH on Wispr Flow's launcher; the same rule also matched signed GitHub
    Desktop, so it is disabled as KNOWN_NOISY.
  - Real CI runner audits (ci.yml step): the first runs found false HIGHs on Ubuntu snapd and the Azure agent, and
    plantable LOWs on elevated Windows. After the fixes: Linux 124 / macOS 18 / Windows 320 entries, all clean.
- [x] T5.8 Multi-layer deobfuscation with decode-chain evidence
  - Verified: 4 layered samples, each encoded and decoded back by a real tool (GNU gzip/base64, .NET DeflateStream,
    Node), are detected only after decoding. 0 findings on 40,014 real files (2.1 GB: Python stdlib, Windows scripts,
    installed apps' JS/JSON/HTML). Benchmark cold 2.5 s, the same as before T5.8.
- [x] T5.9 Rule-pack integrity manifest
  - Verified for real: editing `linux/keyloggers.yar` → `rules verify` TAMPERED, exit 3. Weakening a rule in a
    real YARA Forge 20261220 pack (5,088 rules, reinstalled with its digest) → scan DEGRADED, exit 3. A byte-flipped
    compiled cache is rebuilt to the original bytes.
- [x] T5.10 False-positive + speed pass from the real System32 scan (rule tightening, process pool, gc fix)
- [x] T5.11 Polish: `guardscan --help | head` exited 120 with an Errno 22 traceback (Windows reports a closed pipe as
  EINVAL). The console entry is now `cli:run` with a closed-pipe guard; verified with the installed exe.
  `host`/`deps` summaries now say "autostart entries checked" / "lockfiles checked" instead of "files scanned".
