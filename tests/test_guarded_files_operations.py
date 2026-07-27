"""Operation-level tests exercised through the GuardedFilesystem facade."""

from __future__ import annotations

from pathlib import Path

import hashlib

import pytest

from voscus.guarded_files.errors import (
    AuthorizationMismatchError,
    ExecutionFailedError,
    InvalidPathTypeError,
    InvalidRequestError,
    PreflightStaleError,
)
from voscus.guarded_files.models import AuditOutcome
from tests.guarded_files_support import AGENT, APPROVER, make_config, make_gfs


def _authorize_and(gfs, escalating_call, execute_with_cap):
    """Run an ESCALATE op: trigger the error, authorize, execute with capability."""
    from voscus.guarded_files.errors import (  # noqa: PLC0415
        AuthorizationRequiredError,
    )

    try:
        escalating_call()
        raise AssertionError("expected ESCALATE")
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        return execute_with_cap(cap)


def test_read_returns_content(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello world")
    gfs, _ = make_gfs(tmp_path)
    result = gfs.read("a.txt", actor=AGENT)
    assert result.content == "hello world"
    assert result.encoding == "utf-8"
    assert result.size_bytes == 11
    assert result.audit_outcome is AuditOutcome.SUCCEEDED


def test_read_directory_rejected(tmp_path: Path):
    (tmp_path / "d").mkdir()
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(InvalidPathTypeError):
        # reading a directory: source exists but is not a file -> path type
        gfs.read("d", actor=AGENT)


def test_read_oversized_rejected(tmp_path: Path):
    (tmp_path / "big.txt").write_text("x" * 100)
    cfg = make_config(tmp_path, max_read_bytes=10)
    gfs, _ = make_gfs(tmp_path, config=cfg)
    with pytest.raises(ExecutionFailedError):
        gfs.read("big.txt", actor=AGENT)


def test_write_new_file(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    result = gfs.write("new.txt", "data", actor=AGENT)
    assert result.created is True
    assert (tmp_path / "new.txt").read_text() == "data"


def test_write_binary_content(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    gfs.write("b.bin", b"\x00\x01\x02", actor=AGENT)
    assert (tmp_path / "b.bin").read_bytes() == b"\x00\x01\x02"


def test_overwrite_authorized_creates_backup(tmp_path: Path):
    (tmp_path / "a.txt").write_text("original")
    gfs, _ = make_gfs(tmp_path)
    result = _authorize_and(
        gfs,
        lambda: gfs.write("a.txt", "replaced", actor=AGENT, overwrite=True),
        lambda cap: gfs.write(
            "a.txt", "replaced", actor=AGENT, overwrite=True, capability=cap
        ),
    )
    assert result.overwrote is True
    assert result.backup_created is True
    assert (tmp_path / "a.txt").read_text() == "replaced"
    # backup exists under .voscus/backups
    backups = list((tmp_path / ".voscus" / "backups").iterdir())
    assert backups and (backups[0] / "payload").read_text() == "original"


def test_content_hash_mismatch_after_approval_rejected(tmp_path: Path):
    (tmp_path / "a.txt").write_text("original")
    gfs, _ = make_gfs(tmp_path)
    from voscus.guarded_files.errors import (  # noqa: PLC0415
        AuthorizationRequiredError,
    )

    try:
        gfs.write("a.txt", "approved-content", actor=AGENT, overwrite=True)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        with pytest.raises(AuthorizationMismatchError):
            gfs.write(
                "a.txt", "DIFFERENT", actor=AGENT, overwrite=True, capability=cap
            )
    assert (tmp_path / "a.txt").read_text() == "original"


def test_delete_file_quarantines(tmp_path: Path):
    (tmp_path / "a.txt").write_text("bye")
    gfs, _ = make_gfs(tmp_path)
    result = _authorize_and(
        gfs,
        lambda: gfs.delete("a.txt", actor=AGENT),
        lambda cap: gfs.delete("a.txt", actor=AGENT, capability=cap),
    )
    assert result.quarantined is True
    assert not (tmp_path / "a.txt").exists()
    quarantined = list((tmp_path / ".voscus" / "quarantine").iterdir())
    assert quarantined and (quarantined[0] / "payload").read_text() == "bye"


def test_recursive_delete_denied_without_flag(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(Exception) as exc_info:
        gfs.delete("d", actor=AGENT)
    assert exc_info.value.code == "recursive_operation_not_authorized"


def test_recursive_delete_with_flag(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    result = _authorize_and(
        gfs,
        lambda: gfs.delete("d", actor=AGENT, recursive=True),
        lambda cap: gfs.delete("d", actor=AGENT, recursive=True, capability=cap),
    )
    assert result.was_directory is True
    assert result.entries_removed == 2
    assert not (tmp_path / "d").exists()


def test_mkdir_existing_is_noop(tmp_path: Path):
    (tmp_path / "d").mkdir()
    gfs, _ = make_gfs(tmp_path)
    result = gfs.mkdir("d", actor=AGENT)
    assert result.already_existed is True


def test_mkdir_where_file_exists_rejected(tmp_path: Path):
    (tmp_path / "f").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(Exception) as exc_info:
        gfs.mkdir("f", actor=AGENT)
    # existing file at the path is an overwrite/invalid-type condition
    assert exc_info.value.code in {"path_already_exists", "invalid_path_type",
                                   "overwrite_not_authorized"}


def test_rename_file(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    result = gfs.rename("a.txt", "b.txt", actor=AGENT)
    assert result.overwrote is False
    assert (tmp_path / "b.txt").exists()
    assert not (tmp_path / "a.txt").exists()


def test_rename_destination_overwrite_denied(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "b.txt").write_text("y")
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(Exception) as exc_info:
        gfs.rename("a.txt", "b.txt", actor=AGENT)
    assert exc_info.value.code == "overwrite_not_authorized"


def test_move_directory_into_itself_rejected(tmp_path: Path):
    (tmp_path / "d").mkdir()
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(InvalidRequestError):
        gfs.move("d", "d/inner", actor=AGENT)


def test_fingerprint_mismatch_rejected(tmp_path: Path):
    # A capability minted for one path cannot execute a different path.
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "c.txt").write_text("z")
    gfs, _ = make_gfs(tmp_path)
    from voscus.guarded_files.errors import (  # noqa: PLC0415
        AuthorizationRequiredError,
    )

    try:
        gfs.delete("a.txt", actor=AGENT)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        with pytest.raises(AuthorizationMismatchError):
            gfs.delete("c.txt", actor=AGENT, capability=cap)


def test_stale_state_after_approval_rejected(tmp_path: Path):
    (tmp_path / "a.txt").write_text("original")
    gfs, _ = make_gfs(tmp_path)
    from voscus.guarded_files.errors import (  # noqa: PLC0415
        AuthorizationRequiredError,
    )

    try:
        gfs.delete("a.txt", actor=AGENT)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        (tmp_path / "a.txt").write_text("MODIFIED AFTER APPROVAL")
        with pytest.raises(PreflightStaleError):
            gfs.delete("a.txt", actor=AGENT, capability=cap)
    assert (tmp_path / "a.txt").exists()


def test_oversized_write_rejected_before_temp_creation(tmp_path: Path):
    cfg = make_config(tmp_path, max_write_bytes=10)
    gfs, _ = make_gfs(tmp_path, config=cfg)
    with pytest.raises(ExecutionFailedError):
        gfs.write("big.txt", "x" * 100, actor=AGENT)
    # No temp artifact and no target file were created before the size check.
    assert not (tmp_path / "big.txt").exists()
    assert not any(p.name.startswith(".voscus_tmp_") for p in tmp_path.iterdir())


def test_read_hash_matches_returned_bytes(tmp_path: Path):
    (tmp_path / "a.txt").write_text("consistent content")
    gfs, _ = make_gfs(tmp_path)
    result = gfs.read("a.txt", actor=AGENT)
    returned = result.content.encode("utf-8") if isinstance(result.content, str) else result.content
    assert result.sha256 == hashlib.sha256(returned).hexdigest()


def test_permission_failure_is_sanitized(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)

    def boom(*_a, **_k):
        raise PermissionError("EACCES: /real/secret/path denied")

    gfs._executor._atomic_write = boom  # type: ignore[attr-defined]  # pylint: disable=protected-access
    with pytest.raises(ExecutionFailedError) as exc_info:
        gfs.write("new.txt", "data", actor=AGENT)
    assert exc_info.value.code == "execution_failed"
    # The raw OS error text / path never leaks into the public message.
    assert "EACCES" not in exc_info.value.public_message
    assert "/real/secret/path" not in exc_info.value.public_message
    assert not (tmp_path / "new.txt").exists()


def test_write_with_create_parents(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    result = gfs.write("a/b/c.txt", "deep", actor=AGENT, create_parents=True)
    assert result.created is True
    assert (tmp_path / "a" / "b" / "c.txt").read_text() == "deep"


def test_move_over_existing_quarantines_destination(tmp_path: Path):
    (tmp_path / "src.txt").write_text("SRC")
    (tmp_path / "dst.txt").write_text("OLD-DST")
    gfs, _ = make_gfs(tmp_path)
    result = _authorize_and(
        gfs,
        lambda: gfs.move("src.txt", "dst.txt", actor=AGENT, overwrite=True),
        lambda cap: gfs.move(
            "src.txt", "dst.txt", actor=AGENT, overwrite=True, capability=cap
        ),
    )
    assert result.overwrote is True
    assert result.quarantined_destination is True
    assert (tmp_path / "dst.txt").read_text() == "SRC"
    assert not (tmp_path / "src.txt").exists()
    quarantined = list((tmp_path / ".voscus" / "quarantine").iterdir())
    assert any((q / "payload").read_text() == "OLD-DST" for q in quarantined)


def test_move_directory(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f.txt").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    result = _authorize_and(
        gfs,
        lambda: gfs.move("d", "d2", actor=AGENT, recursive=True),
        lambda cap: gfs.move("d", "d2", actor=AGENT, recursive=True, capability=cap),
    )
    assert result.entries_moved == 2
    assert (tmp_path / "d2" / "f.txt").read_text() == "x"
    assert not (tmp_path / "d").exists()


def test_capability_single_use(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "b.txt").write_text("y")
    gfs, _ = make_gfs(tmp_path)
    from voscus.guarded_files.errors import (  # noqa: PLC0415
        AuthorizationAlreadyUsedError,
        AuthorizationRequiredError,
    )

    try:
        gfs.write("a.txt", "z", actor=AGENT, overwrite=True)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        gfs.write("a.txt", "z", actor=AGENT, overwrite=True, capability=cap)
        with pytest.raises(AuthorizationAlreadyUsedError):
            gfs.write("a.txt", "z", actor=AGENT, overwrite=True, capability=cap)
