"""Operation-level tests exercised through the GuardedFilesystem facade."""

from __future__ import annotations

from pathlib import Path

import hashlib

import pytest

from voscus.approvals.authorization import ApprovalBindingMismatchError
from voscus.guarded_files.errors import (
    AuthorizationRequiredError,
    ExecutionFailedError,
    InvalidPathTypeError,
    InvalidRequestError,
)
from voscus.guarded_files.models import AuditOutcome
from voscus.db.operation_ledger import LedgerConflictError
from tests.approval_flow_support import approved_run, escalate_and_approve
from tests.guarded_files_support import AGENT, executor_of, make_config, make_gfs


def _approved(conn, call):
    """ESCALATE → an operator approves the persisted record → resume the same call.

    ``call`` takes the approval_id. There is no way to shortcut this from a
    test: ``authorize()`` and ``capability=`` are gone, so the only route to an
    approver capability is a real, authenticated, persisted approval.
    """
    return approved_run(conn, call, AuthorizationRequiredError)


def test_read_returns_content(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello world")
    gfs, _ = make_gfs(tmp_path)
    result = gfs.read("a.txt", actor=AGENT, operation_key="legacy-test-operation")
    assert result.content == "hello world"
    assert result.encoding == "utf-8"
    assert result.size_bytes == 11
    assert result.audit_outcome is AuditOutcome.SUCCEEDED


def test_read_directory_rejected(tmp_path: Path):
    (tmp_path / "d").mkdir()
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(InvalidPathTypeError):
        # reading a directory: source exists but is not a file -> path type
        gfs.read("d", actor=AGENT, operation_key="legacy-test-operation")


def test_read_oversized_rejected(tmp_path: Path):
    (tmp_path / "big.txt").write_text("x" * 100)
    cfg = make_config(tmp_path, max_read_bytes=10)
    gfs, _ = make_gfs(tmp_path, config=cfg)
    with pytest.raises(ExecutionFailedError):
        gfs.read("big.txt", actor=AGENT, operation_key="legacy-test-operation")


def test_write_new_file(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    result = gfs.write("new.txt", "data", actor=AGENT, operation_key="legacy-test-operation")
    assert result.created is True
    assert (tmp_path / "new.txt").read_text() == "data"


def test_write_binary_content(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    gfs.write("b.bin", b"\x00\x01\x02", actor=AGENT, operation_key="legacy-test-operation")
    assert (tmp_path / "b.bin").read_bytes() == b"\x00\x01\x02"


def test_overwrite_authorized_creates_backup(tmp_path: Path):
    (tmp_path / "a.txt").write_text("original")
    gfs, conn = make_gfs(tmp_path)
    result = _approved(conn, lambda aid: gfs.write(
        "a.txt", "replaced", actor=AGENT, operation_key="legacy-test-operation", overwrite=True, approval_id=aid
    ))
    assert result.overwrote is True
    assert result.backup_created is True
    assert (tmp_path / "a.txt").read_text() == "replaced"
    # backup exists under .voscus/backups
    backups = list((tmp_path / ".voscus" / "backups").iterdir())
    assert backups and (backups[0] / "payload").read_text() == "original"


def test_content_hash_mismatch_after_approval_rejected(tmp_path: Path):
    # An approval is for one exact request. Resuming it with different content
    # is a different action, and the binding check says so — the request digest
    # is part of the canonical action the approval is bound to.
    (tmp_path / "a.txt").write_text("original")
    gfs, conn = make_gfs(tmp_path)
    approval_id = escalate_and_approve(
        conn,
        lambda: gfs.write("a.txt", "approved-content", actor=AGENT, operation_key="legacy-test-operation", overwrite=True),
        AuthorizationRequiredError,
    )
    with pytest.raises(LedgerConflictError):
        gfs.write("a.txt", "DIFFERENT", actor=AGENT, operation_key="legacy-test-operation", overwrite=True,
                  approval_id=approval_id)
    assert (tmp_path / "a.txt").read_text() == "original"


def test_delete_file_quarantines(tmp_path: Path):
    (tmp_path / "a.txt").write_text("bye")
    gfs, conn = make_gfs(tmp_path)
    result = _approved(conn, lambda aid: gfs.delete(
        "a.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=aid
    ))
    assert result.quarantined is True
    assert not (tmp_path / "a.txt").exists()
    quarantined = list((tmp_path / ".voscus" / "quarantine").iterdir())
    assert quarantined and (quarantined[0] / "payload").read_text() == "bye"


def test_recursive_delete_denied_without_flag(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(Exception) as exc_info:
        gfs.delete("d", actor=AGENT, operation_key="legacy-test-operation")
    assert exc_info.value.code == "recursive_operation_not_authorized"


def test_recursive_delete_with_flag(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    result = _approved(conn, lambda aid: gfs.delete(
        "d", actor=AGENT, operation_key="legacy-test-operation", recursive=True, approval_id=aid
    ))
    assert result.was_directory is True
    assert result.entries_removed == 2
    assert not (tmp_path / "d").exists()


def test_mkdir_existing_is_noop(tmp_path: Path):
    (tmp_path / "d").mkdir()
    gfs, _ = make_gfs(tmp_path)
    result = gfs.mkdir("d", actor=AGENT, operation_key="legacy-test-operation")
    assert result.already_existed is True


def test_mkdir_where_file_exists_rejected(tmp_path: Path):
    (tmp_path / "f").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(Exception) as exc_info:
        gfs.mkdir("f", actor=AGENT, operation_key="legacy-test-operation")
    # existing file at the path is an overwrite/invalid-type condition
    assert exc_info.value.code in {"path_already_exists", "invalid_path_type",
                                   "overwrite_not_authorized"}


def test_rename_file(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    gfs, _ = make_gfs(tmp_path)
    result = gfs.rename("a.txt", "b.txt", actor=AGENT, operation_key="legacy-test-operation")
    assert result.overwrote is False
    assert (tmp_path / "b.txt").exists()
    assert not (tmp_path / "a.txt").exists()


def test_rename_destination_overwrite_denied(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "b.txt").write_text("y")
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(Exception) as exc_info:
        gfs.rename("a.txt", "b.txt", actor=AGENT, operation_key="legacy-test-operation")
    assert exc_info.value.code == "overwrite_not_authorized"


def test_move_directory_into_itself_rejected(tmp_path: Path):
    (tmp_path / "d").mkdir()
    gfs, _ = make_gfs(tmp_path)
    with pytest.raises(InvalidRequestError):
        gfs.move("d", "d/inner", actor=AGENT, operation_key="legacy-test-operation")


def test_approval_for_one_path_cannot_execute_another(tmp_path: Path):
    # An approval granted for one path cannot execute a different path.
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "c.txt").write_text("z")
    gfs, conn = make_gfs(tmp_path)
    approval_id = escalate_and_approve(
        conn, lambda: gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation"), AuthorizationRequiredError
    )
    with pytest.raises(LedgerConflictError):
        gfs.delete("c.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=approval_id)
    assert (tmp_path / "a.txt").exists() and (tmp_path / "c.txt").exists()


def test_stale_state_after_approval_rejected(tmp_path: Path):
    # State moved between the escalation and the resume. The approval was for
    # the operation as assessed THEN, and the assessment digest is part of the
    # canonical action it is bound to, so the resume is refused rather than
    # executed against state nobody reviewed.
    (tmp_path / "a.txt").write_text("original")
    gfs, conn = make_gfs(tmp_path)
    approval_id = escalate_and_approve(
        conn, lambda: gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation"), AuthorizationRequiredError
    )
    (tmp_path / "a.txt").write_text("MODIFIED AFTER APPROVAL")
    with pytest.raises(ApprovalBindingMismatchError):
        gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=approval_id)
    assert (tmp_path / "a.txt").exists()


def test_oversized_write_rejected_before_temp_creation(tmp_path: Path):
    cfg = make_config(tmp_path, max_write_bytes=10)
    gfs, _ = make_gfs(tmp_path, config=cfg)
    with pytest.raises(ExecutionFailedError):
        gfs.write("big.txt", "x" * 100, actor=AGENT, operation_key="legacy-test-operation")
    # No temp artifact and no target file were created before the size check.
    assert not (tmp_path / "big.txt").exists()
    assert not any(p.name.startswith(".voscus_tmp_") for p in tmp_path.iterdir())


def test_read_hash_matches_returned_bytes(tmp_path: Path):
    (tmp_path / "a.txt").write_text("consistent content")
    gfs, _ = make_gfs(tmp_path)
    result = gfs.read("a.txt", actor=AGENT, operation_key="legacy-test-operation")
    returned = result.content.encode("utf-8") if isinstance(result.content, str) else result.content
    assert result.sha256 == hashlib.sha256(returned).hexdigest()


def test_permission_failure_is_sanitized(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)

    def boom(*_a, **_k):
        raise PermissionError("EACCES: /real/secret/path denied")

    executor_of(gfs)._atomic_write = boom  # type: ignore[attr-defined]  # pylint: disable=protected-access
    with pytest.raises(ExecutionFailedError) as exc_info:
        gfs.write("new.txt", "data", actor=AGENT, operation_key="legacy-test-operation")
    assert exc_info.value.code == "execution_failed"
    # The raw OS error text / path never leaks into the public message.
    assert "EACCES" not in exc_info.value.public_message
    assert "/real/secret/path" not in exc_info.value.public_message
    assert not (tmp_path / "new.txt").exists()


def test_write_with_create_parents(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    result = gfs.write("a/b/c.txt", "deep", actor=AGENT, operation_key="legacy-test-operation", create_parents=True)
    assert result.created is True
    assert (tmp_path / "a" / "b" / "c.txt").read_text() == "deep"


def test_move_over_existing_quarantines_destination(tmp_path: Path):
    (tmp_path / "src.txt").write_text("SRC")
    (tmp_path / "dst.txt").write_text("OLD-DST")
    gfs, conn = make_gfs(tmp_path)
    result = _approved(conn, lambda aid: gfs.move(
        "src.txt", "dst.txt", actor=AGENT, operation_key="legacy-test-operation", overwrite=True, approval_id=aid
    ))
    assert result.overwrote is True
    assert result.quarantined_destination is True
    assert (tmp_path / "dst.txt").read_text() == "SRC"
    assert not (tmp_path / "src.txt").exists()
    quarantined = list((tmp_path / ".voscus" / "quarantine").iterdir())
    assert any((q / "payload").read_text() == "OLD-DST" for q in quarantined)


def test_move_directory(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f.txt").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    result = _approved(conn, lambda aid: gfs.move(
        "d", "d2", actor=AGENT, operation_key="legacy-test-operation", recursive=True, approval_id=aid
    ))
    assert result.entries_moved == 2
    assert (tmp_path / "d2" / "f.txt").read_text() == "x"
    assert not (tmp_path / "d").exists()


def test_a_spent_approval_cannot_be_spent_again(tmp_path: Path):
    # Single-use now lives on the PERSISTED approval, not on a capability object
    # a caller holds: the escalation row is stamped consumed inside the same
    # transaction as the execution claim, so a replay cannot execute again.
    (tmp_path / "a.txt").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    approval_id = escalate_and_approve(
        conn,
        lambda: gfs.write("a.txt", "z", actor=AGENT, operation_key="legacy-test-operation", overwrite=True),
        AuthorizationRequiredError,
    )
    gfs.write("a.txt", "z", actor=AGENT, operation_key="legacy-test-operation", overwrite=True, approval_id=approval_id)

    replay = gfs.write(
        "a.txt", "z", actor=AGENT, operation_key="legacy-test-operation",
        overwrite=True, approval_id=approval_id,
    )
    assert replay.new_sha256 == hashlib.sha256(b"z").hexdigest()

    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    spent = conn.execute(
        "SELECT authorization_consumed_at, authorization_execution_id "
        "FROM escalations WHERE escalation_id = ?",
        (approval_id,),
    ).fetchone()
    assert spent["authorization_consumed_at"] is not None
    assert spent["authorization_execution_id"] is not None
