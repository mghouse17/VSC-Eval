"""Crash / failure-boundary tests for the executor (R31–R34).

Each test drives ``FilesystemExecutor`` directly with a minted capability and
injects a failure at a precise boundary, then asserts the capability state, the
internal ``AuditOutcome``, on-disk state (source / destination / backup /
quarantine), the audit rows, and the sanitized public error.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from tests.linkage_support import persist_action_and_decision
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files import CapabilityRegistry, GuardedFilesystemConfig
from voscus.guarded_files import executor as executor_mod
from voscus.guarded_files import preflight
from voscus.guarded_files.errors import ExecutionFailedError
from voscus.guarded_files.executor import FilesystemExecutor
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import (
    AuditOutcome,
    FilesystemActionRequest,
    FilesystemOperation,
)
from tests.guarded_files_support import AGENT, not_a_repo_runner


def _prepare(tmp_path: Path, request: FilesystemActionRequest):
    config = GuardedFilesystemConfig.for_workspace(str(tmp_path))
    registry = CapabilityRegistry()
    inspector = GitInspector(not_a_repo_runner)
    conn = connect_db(":memory:")
    initialize_db(conn)
    execu = FilesystemExecutor(
        config, registry, active_policy_digest=lambda: "d"
    )
    assessment = preflight.assess(request, AGENT, config, git_inspector=inspector)
    # Real rows, not "act"/"dec": the executor writes genuine audit linkage and
    # audit_log has foreign keys to actions/decisions, so placeholders would
    # make every audit write fail — and the executor's audit-failure recovery
    # would then swallow the very events these tests assert on.
    action_id, decision_id = persist_action_and_decision(conn)
    cap = registry.issue_engine(
        request_fingerprint=assessment.request_fingerprint,
        assessment_fingerprint=assessment.assessment_fingerprint,
        action_id=action_id, decision_id=decision_id, decision="ESCALATE",
        policy_version="v", policy_digest="d", approval_reference=None,
        ttl_seconds=300, warnings=(),
    )
    return execu, cap, conn, registry, inspector


def _run(execu, request, cap, conn, inspector):
    return execu.execute(request, cap, actor=AGENT, conn=conn, git_inspector=inspector)


def _patch_audit_raise_on(monkeypatch, execu, event, exc):
    original = execu._audit  # pylint: disable=protected-access

    def fake(conn, capability, fresh, *, event_type, actor, extra):
        if event_type == event:
            raise exc
        return original(
            conn, capability, fresh, event_type=event_type, actor=actor, extra=extra
        )

    monkeypatch.setattr(execu, "_audit", fake)


def _event_count(conn, event_type) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type=?", (event_type,)
    ).fetchone()[0]


def _last_failed_outcome(conn) -> str | None:
    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type='guarded_fs_failed' "
        "ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None
    return json.loads(row[0]).get("outcome")


def _write_overwrite(tmp_path: Path):
    (tmp_path / "a.txt").write_text("ORIGINAL")
    return FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="NEW", overwrite=True
    )


# 1 — execution_started audit fails before any mutation
def test_started_audit_fails_before_mutation(tmp_path, monkeypatch):
    request = _write_overwrite(tmp_path)
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    _patch_audit_raise_on(monkeypatch, execu, "guarded_fs_execution_started", RuntimeError())
    with pytest.raises(ExecutionFailedError):
        _run(execu, request, cap, conn, inspector)
    assert registry.state_of(cap) == "issued"  # released
    assert _event_count(conn, "guarded_fs_execution_started") == 0
    assert (tmp_path / "a.txt").read_text() == "ORIGINAL"


# 2 — backup fails before target mutation
def test_backup_fails_before_mutation(tmp_path, monkeypatch):
    request = _write_overwrite(tmp_path)
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    monkeypatch.setattr(
        execu, "_prepare_backup",
        lambda *a, **k: (_ for _ in ()).throw(OSError("backup boom")),
    )
    with pytest.raises(ExecutionFailedError):
        _run(execu, request, cap, conn, inspector)
    assert registry.state_of(cap) == "issued"  # released
    assert (tmp_path / "a.txt").read_text() == "ORIGINAL"
    assert _last_failed_outcome(conn) == AuditOutcome.FAILED_BEFORE_CHANGE.value


# 3 — backup succeeds, mutation fails → recovery artifact cleaned, released
def test_mutation_fails_after_backup(tmp_path, monkeypatch):
    request = _write_overwrite(tmp_path)
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    monkeypatch.setattr(
        execu, "_atomic_write",
        lambda *a, **k: (_ for _ in ()).throw(OSError("write boom")),
    )
    with pytest.raises(ExecutionFailedError):
        _run(execu, request, cap, conn, inspector)
    assert registry.state_of(cap) == "issued"  # released after cleanup
    assert (tmp_path / "a.txt").read_text() == "ORIGINAL"
    # The prepared backup op-dir was cleaned up.
    backups = tmp_path / ".voscus" / "backups"
    assert not backups.exists() or not list(backups.iterdir())
    assert _last_failed_outcome(conn) == AuditOutcome.FAILED_AFTER_RECOVERY_PREPARATION.value


# 4 — nested mkdir partially succeeds then fails → created dirs removed
def test_nested_mkdir_partial_failure_recovers(tmp_path, monkeypatch):
    request = FilesystemActionRequest(
        operation=FilesystemOperation.MKDIR, path="a/b/c", create_parents=True
    )
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    original = execu._mkdir_one  # pylint: disable=protected-access
    calls = {"n": 0}

    def flaky(abs_dir, progress):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise OSError("mkdir boom")
        return original(abs_dir, progress)

    monkeypatch.setattr(execu, "_mkdir_one", flaky)
    with pytest.raises(ExecutionFailedError):
        _run(execu, request, cap, conn, inspector)
    assert registry.state_of(cap) == "consumed"
    assert not (tmp_path / "a").exists()  # rolled back
    assert _last_failed_outcome(conn) == AuditOutcome.PARTIAL_MUTATION_RECOVERED.value


# 5 — destination quarantine succeeds but source move fails → destination restored
def test_move_source_fails_after_dest_quarantine(tmp_path, monkeypatch):
    (tmp_path / "src.txt").write_text("SRC")
    (tmp_path / "dst.txt").write_text("DST")
    request = FilesystemActionRequest(
        operation=FilesystemOperation.MOVE, path="src.txt",
        destination="dst.txt", overwrite=True,
    )
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    monkeypatch.setattr(
        execu, "_perform_rename",
        lambda *a, **k: (_ for _ in ()).throw(OSError("rename boom")),
    )
    with pytest.raises(ExecutionFailedError):
        _run(execu, request, cap, conn, inspector)
    assert registry.state_of(cap) == "consumed"
    assert (tmp_path / "dst.txt").read_text() == "DST"  # destination restored
    assert (tmp_path / "src.txt").read_text() == "SRC"  # source untouched
    assert _last_failed_outcome(conn) == AuditOutcome.PARTIAL_MUTATION_RECOVERED.value


# 6 — mutation succeeds, final audit fails, recovery succeeds → rolled back
def test_final_audit_fails_recovery_succeeds(tmp_path, monkeypatch):
    request = _write_overwrite(tmp_path)
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    _patch_audit_raise_on(monkeypatch, execu, "guarded_fs_executed", sqlite3.OperationalError())
    result = _run(execu, request, cap, conn, inspector)
    assert result.audit_outcome is AuditOutcome.MUTATION_RECOVERED_AFTER_AUDIT_FAILURE
    assert registry.state_of(cap) == "consumed"
    # No unaudited mutation persists: the file is rolled back to the original.
    assert (tmp_path / "a.txt").read_text() == "ORIGINAL"


# 7 — mutation succeeds, final audit fails, recovery fails → state unknown
def test_final_audit_fails_recovery_fails(tmp_path, monkeypatch):
    request = _write_overwrite(tmp_path)
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    _patch_audit_raise_on(monkeypatch, execu, "guarded_fs_executed", sqlite3.OperationalError())
    monkeypatch.setattr(execu, "_recover", lambda progress: False)
    result = _run(execu, request, cap, conn, inspector)
    assert result.audit_outcome is AuditOutcome.STATE_UNKNOWN
    assert registry.state_of(cap) == "consumed"


# 8 — mutation fails before change AND failure-audit append also fails
def test_failure_audit_also_fails(tmp_path, monkeypatch):
    request = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="new.txt", content="X"
    )
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    monkeypatch.setattr(
        execu, "_atomic_write",
        lambda *a, **k: (_ for _ in ()).throw(OSError("write boom")),
    )
    original_append = executor_mod.append_audit_event

    def failing_append(conn_, *, event_type, **kwargs):
        if event_type == "guarded_fs_failed":
            raise sqlite3.OperationalError("audit boom")
        return original_append(conn_, event_type=event_type, **kwargs)

    monkeypatch.setattr(executor_mod, "append_audit_event", failing_append)
    with pytest.raises(ExecutionFailedError):
        _run(execu, request, cap, conn, inspector)
    assert registry.state_of(cap) == "issued"  # released (nothing changed)
    assert not (tmp_path / "new.txt").exists()
    assert _event_count(conn, "guarded_fs_failed") == 0  # append was swallowed


# 9 — read executed-audit fails → content returned, SUCCEEDED_AUDIT_FAILED
def test_read_audit_fails_returns_content(tmp_path, monkeypatch):
    (tmp_path / "r.txt").write_text("hello")
    request = FilesystemActionRequest(operation=FilesystemOperation.READ, path="r.txt")
    execu, cap, conn, registry, inspector = _prepare(tmp_path, request)
    _patch_audit_raise_on(monkeypatch, execu, "guarded_fs_executed", sqlite3.OperationalError())
    result = _run(execu, request, cap, conn, inspector)
    assert result.audit_outcome is AuditOutcome.SUCCEEDED_AUDIT_FAILED
    assert result.content == "hello"
    assert registry.state_of(cap) == "consumed"
