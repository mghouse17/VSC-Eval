"""Executable trust (S2) and stdin binding (S11) unit tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.guarded_shell.executable import assess_executable, hash_file
from voscus.guarded_shell.errors import InvalidStdinError
from voscus.guarded_shell.models import StdinMode, StdinPolicy
from voscus.guarded_shell.stdin import assess_stdin
from tests.guarded_shell_support import PYEXE, make_config, make_trusted_copy


def test_canonical_path_hash_pinned_trust(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path.parent)
    sha, status = hash_file(exe, 10 ** 9)
    assert status == "ok"
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(exe): sha})
    result = assess_executable(exe, (), cfg)
    assert result.trusted is True
    assert result.sha256 == sha


def test_hash_mismatch_not_trusted(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path.parent)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(exe): "deadbeef"})
    assert assess_executable(exe, (), cfg).trusted is False


def test_basename_does_not_establish_trust(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path.parent)
    # Allowlisting only the basename must NOT trust the resolved canonical path.
    cfg = make_config(tmp_path, allowed_executables={"tool": None})
    assert assess_executable(exe, (), cfg).trusted is False


def test_in_workspace_executable_not_trusted_by_path(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path)  # inside the workspace
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(exe): None})
    result = assess_executable(exe, (), cfg)
    assert result.in_workspace is True
    assert result.trusted is False  # path-only trust denied for in-workspace exes


def test_in_workspace_executable_trusted_when_hash_pinned(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path)
    sha, _ = hash_file(exe, 10 ** 9)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(exe): sha})
    assert assess_executable(exe, (), cfg).trusted is True


def test_unresolvable_executable(tmp_path: Path):
    cfg = make_config(tmp_path)
    result = assess_executable("definitely-not-a-real-cmd-xyz", (), cfg)
    assert result.resolved_path is None
    assert result.exists is False


def test_stdin_devnull(tmp_path: Path):
    assert assess_stdin(StdinPolicy(), make_config(tmp_path)) == "devnull"


def test_stdin_bytes_binding(tmp_path: Path):
    binding = assess_stdin(
        StdinPolicy(mode=StdinMode.BYTES, data=b"hello"), make_config(tmp_path)
    )
    assert binding.startswith("bytes:")
    assert len(binding.split(":", 1)[1]) == 64


def test_stdin_text_binding(tmp_path: Path):
    binding = assess_stdin(
        StdinPolicy(mode=StdinMode.TEXT, data="hello"), make_config(tmp_path)
    )
    assert binding.startswith("text:")


def test_stdin_secret_uses_hmac(tmp_path: Path):
    binding = assess_stdin(
        StdinPolicy(mode=StdinMode.BYTES, data=b"secret", secret=True),
        make_config(tmp_path),
    )
    assert binding.startswith("secret:")


def test_stdin_oversized_rejected(tmp_path: Path):
    cfg = make_config(tmp_path, max_stdin_bytes=3)
    with pytest.raises(InvalidStdinError):
        assess_stdin(StdinPolicy(mode=StdinMode.BYTES, data=b"toolong"), cfg)


def test_stdin_policy_rejects_wrong_data_type():
    with pytest.raises(Exception):  # noqa: PT011 - InvalidRequestError
        StdinPolicy(mode=StdinMode.BYTES, data="not-bytes")
