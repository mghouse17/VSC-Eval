"""Request model validation and configuration fail-closed tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.guarded_files import GuardedFilesystemConfig
from voscus.guarded_files.errors import CapabilityUnavailableError, InvalidRequestError
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation


def test_read_request_valid():
    req = FilesystemActionRequest(operation=FilesystemOperation.READ, path="a.txt")
    assert req.destination is None


def test_read_rejects_content():
    with pytest.raises(InvalidRequestError):
        FilesystemActionRequest(
            operation=FilesystemOperation.READ, path="a.txt", content="x"
        )


def test_write_requires_content():
    with pytest.raises(InvalidRequestError):
        FilesystemActionRequest(operation=FilesystemOperation.WRITE, path="a.txt")


def test_write_content_hash_stable():
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="hello"
    )
    assert req.content_sha256() == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )
    assert req.content_bytes() == b"hello"


def test_rename_requires_destination():
    with pytest.raises(InvalidRequestError):
        FilesystemActionRequest(operation=FilesystemOperation.RENAME, path="a.txt")


def test_read_rejects_destination():
    with pytest.raises(InvalidRequestError):
        FilesystemActionRequest(
            operation=FilesystemOperation.READ, path="a.txt", destination="b.txt"
        )


def test_recursive_only_for_directory_ops():
    with pytest.raises(InvalidRequestError):
        FilesystemActionRequest(
            operation=FilesystemOperation.WRITE, path="a.txt",
            content="x", recursive=True,
        )


def test_empty_path_rejected():
    with pytest.raises(InvalidRequestError):
        FilesystemActionRequest(operation=FilesystemOperation.READ, path="   ")


def test_config_fails_closed_when_root_unset(monkeypatch):
    class _Cfg:
        VOSCUS_WORKSPACE_ROOT = None

    with pytest.raises(CapabilityUnavailableError):
        GuardedFilesystemConfig.from_config(_Cfg)


def test_config_rejects_relative_root():
    with pytest.raises(CapabilityUnavailableError):
        GuardedFilesystemConfig.for_workspace("relative/path")


def test_config_rejects_missing_root(tmp_path: Path):
    missing = tmp_path / "does_not_exist"
    with pytest.raises(CapabilityUnavailableError):
        GuardedFilesystemConfig.for_workspace(str(missing))


def test_config_derives_state_dirs(tmp_path: Path):
    cfg = GuardedFilesystemConfig.for_workspace(str(tmp_path))
    assert cfg.state_root == cfg.workspace_root / ".voscus"
    assert cfg.backup_root == cfg.state_root / "backups"
    assert cfg.quarantine_root == cfg.state_root / "quarantine"


def test_config_rejects_allow_symlinks(tmp_path: Path):
    with pytest.raises(CapabilityUnavailableError):
        GuardedFilesystemConfig.for_workspace(str(tmp_path), allow_symlinks=True)


def test_config_clamps_default_ttl(tmp_path: Path):
    cfg = GuardedFilesystemConfig.for_workspace(
        str(tmp_path),
        default_capability_ttl_seconds=99999,
        max_capability_ttl_seconds=600,
    )
    assert cfg.default_capability_ttl_seconds == 600
