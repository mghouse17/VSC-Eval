"""Environment classification + secret HMAC tests (S6, S7)."""

from __future__ import annotations

import os
from pathlib import Path

from voscus.guarded_shell.environment import assess_environment, build_child_environment
from tests.guarded_shell_support import make_config


def test_dangerous_loader_vars_blocked(tmp_path: Path):
    cfg = make_config(tmp_path)
    _assessment, blocked = assess_environment(
        {"LD_PRELOAD": "/tmp/evil.so", "PATH": "/tmp", "SAFE": "ok"}, cfg
    )
    assert set(blocked) == {"LD_PRELOAD", "PATH"}


def test_secret_values_hmac_bound_not_stored(tmp_path: Path):
    cfg = make_config(tmp_path)
    assessment, _blocked = assess_environment(
        {"API_KEY": "supersecretvalue", "NORMAL": "plain"}, cfg
    )
    assert "API_KEY" in assessment.secret_names
    # The raw secret value never appears in the assessment / bindings.
    serialized = str(assessment.to_dict()) + str(dict(assessment.secret_bindings))
    assert "supersecretvalue" not in serialized
    # Binding is a stable HMAC (64 hex chars).
    assert len(assessment.secret_bindings["API_KEY"]) == 64


def test_env_digest_excludes_secret_values(tmp_path: Path):
    cfg = make_config(tmp_path)
    a1, _ = assess_environment({"NORMAL": "x", "TOKEN": "secret-A"}, cfg)
    a2, _ = assess_environment({"NORMAL": "x", "TOKEN": "secret-B"}, cfg)
    # Digest covers non-secret values only, so a changed secret value does not
    # change env_digest (but the HMAC binding does).
    assert a1.env_digest == a2.env_digest
    assert a1.secret_bindings["TOKEN"] != a2.secret_bindings["TOKEN"]


def test_build_child_environment_is_minimal(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALLOWED_VAR", "from-parent")
    monkeypatch.setenv("NOT_ALLOWED", "should-not-leak")
    cfg = make_config(tmp_path, env_allowlist=frozenset({"ALLOWED_VAR"}))
    child = build_child_environment({"REQUESTED": "value", "PATH": "/tmp"}, cfg)
    assert child.get("ALLOWED_VAR") == "from-parent"
    assert "NOT_ALLOWED" not in child
    assert child.get("REQUESTED") == "value"
    assert "PATH" not in child  # dangerous loader never passes through


def test_child_env_does_not_inherit_os_environ(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SOME_RANDOM_VAR", "x")
    cfg = make_config(tmp_path, env_allowlist=frozenset())
    assert build_child_environment(None, cfg) == {}
    _ = os  # keep import meaningful
