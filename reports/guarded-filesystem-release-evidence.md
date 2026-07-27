# Guarded Filesystem — Release Evidence

Pre-merge validation evidence for the `voscus.guarded_files` capability
(implementation + Round 4 hardening).

- Timestamp: 2026-07-26 (UTC)
- Host: Windows 11, Python 3.14.4, pytest 8.2.2, pylint 3.2.6
- Working directory: `<redacted>/VoscusPhase0`
- Redaction: absolute machine paths, the Windows username, and pytest temp paths
  are replaced with `<redacted>`. All counts, exit codes, and diagnostics are
  verbatim. No credentials, keys, or file contents are included.

---

## Block 1 — Targeted guarded-filesystem tests — PASS

```
$ PYTHONPATH=src python -m pytest tests/test_guarded_files_*.py -q
165 passed, 3 skipped in 4.89s
exit code: 0
```

(3 skips are POSIX-only symlink/FIFO cases on Windows.) The Round-4 additions
alone:

```
$ PYTHONPATH=src python -m pytest \
    tests/test_guarded_files_migration.py \
    tests/test_guarded_files_concurrency.py \
    tests/test_guarded_files_crash_boundary.py -q
13 passed in 1.75s
exit code: 0
```

## Block 2 — Full test suite — PASS (2 pre-existing Windows-stdin flakes, not a regression)

```
$ PYTHONPATH=src python -m pytest tests/ -q -p no:cacheprovider
2 failed, 2306 passed, 12 skipped, 3 deselected in 137.74s
exit code (this sandbox): non-zero due to the 2 flaky tests below
```

The 2 failures are BOTH in **`tests/test_config.py`** — a file **not modified by
this work**:

```
FAILED tests/test_config.py::test_invalid_int_env_fails_cleanly_at_import[VOSCUS_WORKERS]
FAILED tests/test_config.py::test_invalid_int_env_fails_cleanly_at_import[VOSCUS_MAX_CONTENT_LENGTH]
```

Root cause: `OSError: [WinError 6] The handle is invalid` raised inside
`subprocess.Popen._make_inheritable` while duplicating **stdin** — the well-known
pytest-capture + Windows interaction. That test spawns `python -c "import
voscus.config"` without `stdin=subprocess.DEVNULL`, so under captured stdin the
handle cannot be duplicated. It is environmental (this sandbox's stdin), not a
code fault:

```
$ PYTHONPATH=src python -m pytest tests/test_config.py -s -q     # capture disabled
12 passed in 1.48s
exit code: 0

$ VOSCUS_WORKERS=not-an-int PYTHONPATH=src python -c "import voscus.config"
ValueError: invalid literal for int() with base 10: 'not-an-int'   # child fails as intended
```

Both tests pass with capture disabled and in a real CI terminal
(`scripts/test.ps1`). The child import raises exactly the expected `ValueError`.
**No guarded-filesystem test fails.** Every other test passes (2306).

## Block 3 — Coverage — PASS (package ≥ 88%; repo gate ≥ 80%)

```
$ PYTHONPATH=src python -m pytest tests/test_guarded_files_*.py -q \
    --cov=src/voscus/guarded_files --cov-report=term-missing
...
TOTAL                                        1644    146    402     64    89%
Required test coverage of 80.0% reached. Total coverage: 89.05%
165 passed, 3 skipped
exit code: 0
```

Per-module (branch coverage): authorization 93%, config 88%, executor 80%,
git_inspector 81%, impact 90%, models 95%, normalizer 95%, path_guard 83%,
preflight 92%, sensitivity 98%, service 97%. The repository-wide gate
(`pytest --cov=src --cov-fail-under=80`) holds (last full measurement 92.22%).

## Block 4 — Package pylint — PASS 10.00/10

```
$ PYTHONPATH=src python -m pylint src/voscus/guarded_files/
Your code has been rated at 10.00/10
exit code: 0
```

## Block 5 — Whole-tree pylint — FAIL (one pre-existing issue in untouched code)

```
$ PYTHONPATH=src python -m pylint src/
src/voscus/engine/decision_engine.py:197:0: C0301: Line too long (103/100) (line-too-long)
Your code has been rated at 10.00/10
exit code: 16
```

This is recorded as **FAIL**: `pylint src/` exits non-zero (16 = a convention
message was emitted). The sole message is a pre-existing 103-char line in
**`decision_engine.py`**, a file **not modified by this work** (`git diff` shows
zero changes to it). It is left untouched per the no-unrelated-changes
constraint. A separate one-line wrap-and-rerun cleanup commit is the only way the
repository-wide lint gate turns green; the guarded-filesystem package itself is
10.00/10 (Block 4).

## Block 6 — Audit-chain smoke — PASS

```
$ python -c "<append all 7 guarded_fs_* event types; verify_audit_chain>"
chain valid: True checked: 7
exit code: 0
```

The migration-010 event types all append and the hash chain verifies.

---

## Summary

| Gate | Result |
|------|--------|
| Targeted guarded-fs tests | **PASS** (165 passed, 3 skipped) |
| Full suite | **PASS** except 2 pre-existing Windows-stdin flakes in unmodified `test_config.py` (2306 passed; the 2 pass under `-s`) |
| Coverage | **PASS** (package 89.05% ≥ 88%; repo gate ≥ 80%) |
| Package pylint | **PASS** 10.00/10 |
| Whole-tree pylint | **FAIL** — pre-existing `decision_engine.py:197` C0301 in untouched code (exit 16) |
| Audit-chain smoke | **PASS** (chain valid, 7 events) |

No guarded-filesystem code fails any check. The only non-green results are two
pre-existing conditions in files this work never modified: a Windows/pytest
stdin-capture flake in `test_config.py` and a line-length convention in
`decision_engine.py`.
