"""Runtime governance guarantees: capability ownership (M1), exception-safe
reporting/reconciliation (M2), nested independence (M3), fail-closed persistence,
single-use capabilities, and interleaved-audit integrity.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from voscus.agent_runtime import AgentRuntime
from voscus.agent_runtime.runtime import AgentRuntime as _RuntimeClass
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.domain_model.enums import ExecutionStatus
from voscus.guarded_files.authorization import AuthorizationAlreadyUsedError
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from voscus.guarded_shell.models import ShellActionRequest
from tests.agent_runtime_support import (
    ACTOR,
    CONTEXT,
    event_types,
    fs_connector,
    make_runtime,
    new_conn,
    sh_connector,
)
from tests.guarded_shell_support import PYEXE
from voscus.retry_policy import retry_policy_from_config
from voscus.retry_safe import claims


def _read(path: str = "a.txt") -> FilesystemActionRequest:
    return FilesystemActionRequest(operation=FilesystemOperation.READ, path=path)


class _DelegatingConnector:
    """Wraps a real connector, forwarding the protocol verbatim (subclass to tweak)."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.name = inner.name
        self.issue_engine_calls = 0
        self.issue_approver_calls = 0
        self.execute_calls = 0

    def assess(self, request, actor):
        return self._inner.assess(request, actor)

    def build_and_evaluate(self, assessment):
        return self._inner.build_and_evaluate(assessment)

    def issue_engine_capability(self, assessment, evaluation, *, action_id, decision_id):
        self.issue_engine_calls += 1
        return self._inner.issue_engine_capability(
            assessment, evaluation, action_id=action_id, decision_id=decision_id
        )

    def issue_approver_capability(self, assessment, evaluation, *, action_id, decision_id, approver):
        self.issue_approver_calls += 1
        return self._inner.issue_approver_capability(
            assessment, evaluation, action_id=action_id,
            decision_id=decision_id, approver=approver,
        )

    def execute(self, request, capability, actor, conn):
        self.execute_calls += 1
        return self._inner.execute(request, capability, actor, conn)

    def outcome(self, result):
        return self._inner.outcome(result)

    @staticmethod
    def capability_ids(capability):
        return capability.capability_id, capability.operation_id


class _RaisingExecuteConnector(_DelegatingConnector):
    """A connector whose executor always fails (op side raises)."""

    class _OpError(RuntimeError):
        code = "connector_boom"

    def execute(self, request, capability, actor, conn):
        self.execute_calls += 1
        raise self._OpError("connector executor failed")


class _FailingExecutionService(ExecutionService):
    """ExecutionService that raises on a named lifecycle method (report failure)."""

    def __init__(self, conn, *, fail_method: str) -> None:
        super().__init__(conn)
        self._fail_method = fail_method

    def fail_execution(self, *args, **kwargs):
        if self._fail_method == "fail_execution":
            raise RuntimeError("reporting failed")
        return super().fail_execution(*args, **kwargs)

    def complete_execution(self, *args, **kwargs):
        if self._fail_method == "complete_execution":
            raise RuntimeError("reporting failed")
        return super().complete_execution(*args, **kwargs)

    def authorize_execution(self, *args, **kwargs):
        if self._fail_method == "authorize_execution":
            raise RuntimeError("authorize failed")
        return super().authorize_execution(*args, **kwargs)


# ---------------------------------------------------------------------------
# M1 — the connector owns capability issuance; the runtime never mints one.
# ---------------------------------------------------------------------------

def test_connector_mints_capability_exactly_once(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    spy = _DelegatingConnector(fs_connector(tmp_path))

    runtime.execute(spy, _read(), CONTEXT, operation_key="mint-once")

    assert spy.issue_engine_calls == 1
    assert spy.issue_approver_calls == 0
    assert spy.execute_calls == 1


def test_runtime_holds_no_registry():
    """The runtime never touches a capability registry itself (M1 structural)."""
    assert not hasattr(_RuntimeClass, "issue_engine")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    assert not any("registry" in name.lower() for name in vars(runtime))


# ---------------------------------------------------------------------------
# M2 — exception-safe reporting + reconciliation.
# ---------------------------------------------------------------------------

def test_op_failure_dominates_reporting_failure(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    db = DatabaseService(conn)
    executions = _FailingExecutionService(conn, fail_method="fail_execution")
    runtime = AgentRuntime(db, executions, retry_policy=retry_policy_from_config())
    connector = _RaisingExecuteConnector(fs_connector(tmp_path))

    with pytest.raises(_RaisingExecuteConnector._OpError):
        runtime.execute(connector, _read(), CONTEXT, operation_key="op-failure")

    # The original op error dominated; a reconciliation event was appended.
    assert "execution_reconciliation_attempted" in event_types(conn)
    status = conn.execute("SELECT status FROM executions").fetchone()[0]
    assert status == ExecutionStatus.UNKNOWN.value
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_success_then_reporting_failure_is_reconcilable(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    db = DatabaseService(conn)
    executions = _FailingExecutionService(conn, fail_method="complete_execution")
    runtime = AgentRuntime(db, executions, retry_policy=retry_policy_from_config())
    connector = _DelegatingConnector(fs_connector(tmp_path))

    result = runtime.execute(connector, _read(), CONTEXT,
                             operation_key="report-failure")

    # The op ran; only its terminal report failed → surfaced as reconcilable.
    assert result.execution_status is ExecutionStatus.UNKNOWN
    assert connector.execute_calls == 1
    assert "execution_reconciliation_attempted" in event_types(conn)
    status = conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (result.execution_id,),
    ).fetchone()[0]
    assert status == ExecutionStatus.UNKNOWN.value
    conn.commit()
    assert verify_audit_chain(conn).valid is True


# ---------------------------------------------------------------------------
# Fail-closed persistence + lifecycle ordering.
# ---------------------------------------------------------------------------

def test_persist_failure_runs_nothing(tmp_path: Path, monkeypatch):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, db, _ex = make_runtime(conn)
    connector = _DelegatingConnector(fs_connector(tmp_path))

    def boom(*_a, **_k):
        raise RuntimeError("persist failed")

    monkeypatch.setattr(db, "persist_evaluation", boom)
    with pytest.raises(RuntimeError, match="persist failed"):
        runtime.execute(connector, _read(), CONTEXT, operation_key="persist-failure")

    assert connector.execute_calls == 0
    assert "execution_recorded" not in event_types(conn)


def test_execution_service_failure_before_execute_runs_nothing(
    tmp_path: Path, monkeypatch
):
    """An authorization failure during the claim must run nothing.

    The failure is injected at the retry-safe boundary's own ExecutionService
    rather than through AgentRuntime's constructor. That boundary deliberately
    builds its service from the connection it proved, so no caller-supplied
    object can influence a claim that may be retried — which is the point of the
    boundary, and means an injected service is no longer a way to reach it.
    """
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    db = DatabaseService(conn)
    runtime = AgentRuntime(
        db, ExecutionService(conn), retry_policy=retry_policy_from_config()
    )
    connector = _DelegatingConnector(fs_connector(tmp_path))
    monkeypatch.setattr(
        claims, "ExecutionService",
        lambda connection: _FailingExecutionService(
            connection, fail_method="authorize_execution"
        ),
    )

    with pytest.raises(RuntimeError, match="authorize failed"):
        runtime.execute(connector, _read(), CONTEXT, operation_key="authorize-failure")

    assert connector.execute_calls == 0  # never executed the op


# ---------------------------------------------------------------------------
# Single-use capability (replay rejected) surfaced through the runtime.
# ---------------------------------------------------------------------------

def test_capability_is_single_use(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    inner = fs_connector(tmp_path)
    captured: dict[str, Any] = {}

    class _Capturing(_DelegatingConnector):
        def issue_engine_capability(self, assessment, evaluation, *, action_id, decision_id):
            cap = super().issue_engine_capability(
                assessment, evaluation, action_id=action_id, decision_id=decision_id
            )
            captured["cap"] = cap
            return cap

    spy = _Capturing(inner)
    result = runtime.execute(spy, _read(), CONTEXT, operation_key="single-use")
    assert result.execution_status is ExecutionStatus.SUCCEEDED

    # The capability was consumed; replaying it against the executor is rejected.
    with pytest.raises(AuthorizationAlreadyUsedError):
        inner.execute(_read(), captured["cap"], ACTOR, conn)


# ---------------------------------------------------------------------------
# M3 — nested/sequenced operations are independently governed.
# ---------------------------------------------------------------------------

def test_nested_operations_are_independent(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    (tmp_path / "s.txt").write_text("x")
    conn = new_conn()
    runtime, _db, executions = make_runtime(conn)

    # One shared context (only the actor is inherited); each op is fully governed.
    r1 = runtime.execute(fs_connector(tmp_path), _read(), CONTEXT,
                         operation_key="nested-read")
    r2 = runtime.execute(sh_connector(tmp_path),
                         ShellActionRequest(executable=PYEXE, arguments=("--version",)), CONTEXT,
                         operation_key="nested-shell")
    r3 = runtime.execute(
        fs_connector(tmp_path),
        FilesystemActionRequest(operation=FilesystemOperation.RENAME, path="s.txt",
                                destination="d.txt"),
        CONTEXT, operation_key="nested-rename",
    )
    results = [r1, r2, r3]

    # Every id set is distinct — no decision/execution/capability is shared.
    for field in ("request_id", "action_id", "decision_id", "execution_id", "capability_id"):
        values = [getattr(r, field) for r in results]
        assert len(set(values)) == 3, field
    # Each nested op executed under its own independent execution row.
    for r in results:
        persisted = executions.get_execution(r.execution_id)
        assert persisted.status is ExecutionStatus.SUCCEEDED
    conn.commit()
    assert verify_audit_chain(conn).valid is True


# ---------------------------------------------------------------------------
# No bypass + interleaved-audit integrity across many operations.
# ---------------------------------------------------------------------------

def test_single_op_persists_one_decision_and_one_execution(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    runtime.execute(fs_connector(tmp_path), _read(), CONTEXT,
                    operation_key="single-operation")
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1


def test_many_operations_keep_independent_ids_and_valid_chain(tmp_path: Path):
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    execution_ids = set()
    for i in range(5):
        (tmp_path / f"f{i}.txt").write_text("x")
        result = runtime.execute(
            fs_connector(tmp_path), _read(f"f{i}.txt"), CONTEXT,
            operation_key=f"many-{i}",
        )
        execution_ids.add(result.execution_id)
    assert len(execution_ids) == 5
    conn.commit()
    verification = verify_audit_chain(conn)
    assert verification.valid is True


# ---------------------------------------------------------------------------
# Terminal-status reporting maps each connector outcome to the right lifecycle
# transition (SUCCEEDED already covered; the rest are enforced here).
# ---------------------------------------------------------------------------

class _OutcomeOverrideConnector(_DelegatingConnector):
    def __init__(self, inner: Any, status: ExecutionStatus) -> None:
        super().__init__(inner)
        self._status = status

    def outcome(self, result):
        return self._status


@pytest.mark.parametrize(
    "status",
    [ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT, ExecutionStatus.UNKNOWN],
)
def test_terminal_outcome_maps_to_matching_transition(tmp_path: Path, status):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, executions = make_runtime(conn)
    connector = _OutcomeOverrideConnector(fs_connector(tmp_path), status)

    result = runtime.execute(connector, _read(), CONTEXT,
                             operation_key=f"outcome-{status.value}")

    assert result.execution_status is status
    assert executions.get_execution(result.execution_id).status is status
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_result_to_dict_is_json_safe(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    result = runtime.execute(fs_connector(tmp_path), _read(), CONTEXT,
                             operation_key="json-safe")

    payload = result.to_dict()
    assert payload["connector"] == "guarded_files"
    assert payload["execution_status"] == "succeeded"
    assert payload["capability_id"] == result.capability_id
    assert isinstance(payload["connector_result"], dict)  # FilesystemResult.to_dict()
    assert payload["warnings"] == list(result.warnings)


def test_result_to_dict_handles_resultless_connector():
    from voscus.agent_runtime import AgentActionResult  # noqa: PLC0415

    bare = AgentActionResult(
        connector="guarded_files", decision="BLOCK", request_id="r", action_id="a",
        decision_id="d", approval_id=None, execution_id="e", capability_id="c",
        execution_status=ExecutionStatus.FAILED, warnings=(), connector_result=None,
    )
    assert bare.to_dict()["connector_result"] is None
