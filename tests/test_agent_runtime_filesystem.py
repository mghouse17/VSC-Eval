"""Agent-runtime governance over the filesystem connector.

Covers the four dispositions end-to-end (ALLOW/WARN execute; ESCALATE
approved/rejected; BLOCK aborts), the execution lifecycle transitions, and the
decision → approval → execution → audit linkage.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.agent_runtime import (
    AgentRuntime,
    ExecutionBlockedError,
    ExecutionRejectedError,
)
from voscus.db.audit_hash import verify_audit_chain
from voscus.domain_model.enums import ExecutionStatus
from voscus.engine.policy_engine import load_policy_yaml
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from voscus.policy_provider import PolicyProvider
from tests.agent_runtime_support import (
    CONTEXT,
    event_types,
    fs_connector,
    make_runtime,
    new_conn,
    resolving_waiter,
)
from tests.guarded_files_support import ScriptedGitRunner
from voscus.retry_policy import retry_policy_from_config

_BLOCK_READS_YAML = """
schema_version: "0.2.0"
policy_version: "test-block"
name: "block-fs-reads"
source: "test"
hard_blocks:
  - id: "block-fs-read"
    conditions:
      target_system: "filesystem"
      payload.requested.operation: "read"
    reason: "reads are blocked for this test"
"""


def _read(path: str = "a.txt") -> FilesystemActionRequest:
    return FilesystemActionRequest(operation=FilesystemOperation.READ, path=path)


def _overwrite(path: str = "a.txt", content: str = "v2") -> FilesystemActionRequest:
    return FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path=path, content=content, overwrite=True
    )


def test_warn_read_executes_and_succeeds(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, executions = make_runtime(conn)
    result = runtime.execute(fs_connector(tmp_path), _read(), CONTEXT,
                             operation_key="warn-read")

    assert result.decision == "WARN"
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.approval_id is None
    assert result.warnings  # WARN carries reason codes
    persisted = executions.get_execution(result.execution_id)
    assert persisted.status is ExecutionStatus.SUCCEEDED
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_allow_rename_executes(tmp_path: Path):
    (tmp_path / "s.txt").write_text("x")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    req = FilesystemActionRequest(
        operation=FilesystemOperation.RENAME, path="s.txt", destination="d.txt"
    )
    result = runtime.execute(fs_connector(tmp_path), req, CONTEXT,
                             operation_key="allow-rename")

    assert result.decision == "ALLOW"
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.approval_id is None
    assert (tmp_path / "d.txt").exists()


def test_block_never_executes(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    provider = PolicyProvider(path="test", policy_set=load_policy_yaml(_BLOCK_READS_YAML))
    connector = fs_connector(tmp_path, policy_provider=provider)

    with pytest.raises(ExecutionBlockedError) as excinfo:
        runtime.execute(connector, _read(), CONTEXT, operation_key="blocked-read")

    assert excinfo.value.code == "execution_blocked"
    assert excinfo.value.decision == "BLOCK"
    assert excinfo.value.decision_id is not None
    # A decision was persisted, but no execution row was ever created.
    events = event_types(conn)
    assert "decision_recorded" in events
    assert "execution_recorded" not in events
    assert (tmp_path / "a.txt").read_text() == "hello"  # unchanged
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_escalate_rejected_aborts_without_mutation(tmp_path: Path):
    (tmp_path / "a.txt").write_text("v1")
    conn = new_conn()
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    _runtime, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions, waiter=resolving_waiter(conn, db, outcome="rejected"), retry_policy=retry_policy_from_config())

    with pytest.raises(ExecutionRejectedError) as excinfo:
        runtime.execute(fs_connector(tmp_path, runner=runner), _overwrite(), CONTEXT,
                        operation_key="rejected-overwrite")

    assert excinfo.value.code == "execution_rejected"
    assert excinfo.value.approval_id is not None
    assert (tmp_path / "a.txt").read_text() == "v1"  # never mutated
    events = event_types(conn)
    assert "escalation_created" in events
    assert "escalation_resolved" in events
    assert "execution_recorded" not in events  # execution never created
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_escalate_approved_executes_and_links(tmp_path: Path):
    (tmp_path / "a.txt").write_text("v1")
    conn = new_conn()
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    _runtime, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions, waiter=resolving_waiter(conn, db, outcome="approved"), retry_policy=retry_policy_from_config())

    result = runtime.execute(fs_connector(tmp_path, runner=runner), _overwrite(), CONTEXT,
                             operation_key="approved-overwrite")

    assert result.decision == "ESCALATE"
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.approval_id is not None
    assert (tmp_path / "a.txt").read_text() == "v2"

    # Linkage: the execution references the decision + approval, its metadata
    # carries the capability id, and the connector's own executed event is present.
    persisted = executions.get_execution(result.execution_id)
    assert persisted.action_id == result.action_id
    assert persisted.decision_id == result.decision_id
    assert persisted.approval_id == result.approval_id
    assert persisted.metadata["capability_id"] == result.capability_id
    assert persisted.metadata["connector"] == "guarded_files"
    events = event_types(conn)
    for expected in (
        "action_recorded", "decision_recorded", "escalation_created",
        "escalation_resolved", "execution_recorded", "guarded_fs_executed",
    ):
        assert expected in events, expected
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_lifecycle_transitions_recorded(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    result = runtime.execute(fs_connector(tmp_path), _read(), CONTEXT,
                             operation_key="lifecycle-read")

    transitions = [
        row[0]
        for row in conn.execute(
            "SELECT decision FROM audit_log WHERE event_type = 'execution_transitioned' "
            "ORDER BY rowid"
        ).fetchall()
    ]
    # PENDING -> AUTHORIZED -> EXECUTING -> SUCCEEDED = three transitions.
    assert len(transitions) == 3
    assert result.execution_status is ExecutionStatus.SUCCEEDED
