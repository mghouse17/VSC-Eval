"""GuardedShellConfig fail-closed + allowlist tests (M1, S2)."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.guarded_shell import GuardedShellConfig
from voscus.guarded_shell.config import MIN_HMAC_KEY_BYTES, _parse_allowlist
from voscus.guarded_shell.errors import CapabilityUnavailableError


def test_fails_closed_without_workspace_root():
    class _Cfg:
        VOSCUS_WORKSPACE_ROOT = None

    with pytest.raises(CapabilityUnavailableError):
        GuardedShellConfig.from_config(_Cfg)


def test_fails_closed_without_hmac_key(tmp_path: Path):
    class _Cfg:
        VOSCUS_WORKSPACE_ROOT = str(tmp_path)
        VOSCUS_FILES_POLICY_PATH = "policies/filesystem.yaml"
        VOSCUS_FILES_MAX_READ_BYTES = 10
        VOSCUS_FILES_MAX_WRITE_BYTES = 10
        VOSCUS_FILES_MAX_HASH_BYTES = 10
        VOSCUS_FILES_MAX_IMPACT_ENTRIES = 10
        VOSCUS_FILES_ALLOW_SYMLINKS = False
        VOSCUS_FILES_BACKUP_ENABLED = True
        VOSCUS_FILES_QUARANTINE_ENABLED = True
        VOSCUS_FILES_PROTECTED_PATHS = ""
        VOSCUS_FILES_CAPABILITY_TTL_SECONDS = 300
        VOSCUS_FILES_MAX_CAPABILITY_TTL_SECONDS = 1800
        VOSCUS_SHELL_HMAC_KEY = None

    with pytest.raises(CapabilityUnavailableError):
        GuardedShellConfig.from_config(_Cfg)


def test_weak_hmac_key_rejected(tmp_path: Path):
    with pytest.raises(CapabilityUnavailableError):
        GuardedShellConfig.for_workspace(str(tmp_path), hmac_key=b"tooshort")


def test_min_hmac_key_length():
    assert MIN_HMAC_KEY_BYTES == 32


def test_allowlist_parsing():
    parsed = _parse_allowlist("/usr/bin/git, /opt/tool=ABC123 , ")
    import os  # noqa: PLC0415

    assert parsed[os.path.normcase(os.path.abspath("/usr/bin/git"))] is None
    assert parsed[os.path.normcase(os.path.abspath("/opt/tool"))] == "abc123"


def test_is_allowlisted_requires_hash_when_pinned(tmp_path: Path):
    import os  # noqa: PLC0415

    path = os.path.normcase(str(tmp_path / "exe"))
    cfg = GuardedShellConfig.for_workspace(
        str(tmp_path), allowed_executables={path: "deadbeef"}
    )
    assert cfg.is_allowlisted(path, "deadbeef") is True
    assert cfg.is_allowlisted(path, "other") is False
    assert cfg.is_allowlisted(path, None) is False


def test_is_allowlisted_path_only(tmp_path: Path):
    import os  # noqa: PLC0415

    path = os.path.normcase(str(tmp_path / "exe"))
    cfg = GuardedShellConfig.for_workspace(str(tmp_path), allowed_executables={path: None})
    assert cfg.is_allowlisted(path, None) is True
    assert cfg.is_allowlisted(os.path.normcase(str(tmp_path / "other")), None) is False
