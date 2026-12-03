"""Credential helper regression tests for the isolated Git transport."""

from __future__ import annotations

import os
from pathlib import Path
import sys

from tests.subprocess_support import run_isolated

_ROOT = Path(__file__).resolve().parent.parent
_HELPER = _ROOT / "scripts" / "git_askpass.py"


def _run(prompt: str, token_file: Path | None):
    """Invoke the helper with all three standard handles redirected.

    ``capture_output`` alone leaves stdin inherited, and under pytest's capture
    the inherited handle is not a real OS handle -- so ``subprocess`` fails
    duplicating it with ``OSError: [WinError 6]``. Whether a given run trips
    depends on the surrounding capture state, which is what made this look like
    flakiness rather than the deterministic call-site defect it is. See
    ``tests/subprocess_support``, which exists precisely so this cannot be
    forgotten at a new call site; this one predated it.
    """
    env = dict(os.environ)
    if token_file is None:
        env.pop("VOSCUS_GIT_HTTPS_TOKEN_FILE", None)
    else:
        env["VOSCUS_GIT_HTTPS_TOKEN_FILE"] = str(token_file.resolve())
    return run_isolated(
        [sys.executable, str(_HELPER), prompt],
        check=False, timeout=10, env=env,
    )


def test_askpass_returns_fixed_username_without_reading_token():
    result = _run("Username for 'https://github.com':", None)
    assert result.returncode == 0
    assert result.stdout.strip() == "x-access-token"


def test_askpass_reads_password_from_bounded_secret_file(tmp_path: Path):
    token_file = tmp_path / "token"
    token_file.write_text("scoped-token\n", encoding="utf-8")
    result = _run("Password for 'https://github.com':", token_file)
    assert result.returncode == 0
    assert result.stdout.strip() == "scoped-token"


def test_askpass_fails_closed_for_unknown_prompt_or_missing_secret(tmp_path: Path):
    assert _run("Unrecognized prompt", tmp_path / "missing").returncode != 0
    assert _run("Password:", None).returncode != 0
