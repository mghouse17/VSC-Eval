"""Agent-runtime governance over the shell connector.

Confirms the same governed path drives the shell connector: ALLOW executes
automatically, and an ESCALATE (declared network) waits for approval — approved
runs to SUCCEEDED, rejected aborts before spawning.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.agent_runtime import AgentRuntime, ExecutionRejectedError
from voscus.db.audit_hash import verify_audit_chain
from voscus.domain_model.enums import ExecutionStatus
from voscus.guarded_shell.models import NetworkDeclaration, ShellActionRequest
from tests.agent_runtime_support import (
    CONTEXT,
    event_types,
    make_runtime,
    new_conn,
    resolving_waiter,
    sh_connector,
)
from tests.guarded_shell_support import PYEXE
from voscus.retry_policy import retry_policy_from_config


def _version() -> ShellActionRequest:
    return ShellActionRequest(executable=PYEXE, arguments=("--version",))


def _version_network() -> ShellActionRequest:
    return ShellActionRequest(
        executable=PYEXE, arguments=("--version",),
        declared_network=NetworkDeclaration(required=True),
    )


def test_allow_command_executes_and_succeeds(tmp_path: Path):
    conn = new_conn()
    runtime, _db, executions = make_runtime(conn)
    result = runtime.execute(sh_connector(tmp_path), _version(), CONTEXT,
                             operation_key="allow-version")

    assert result.decision in {"ALLOW", "WARN"}
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.connector == "guarded_shell"
    assert executions.get_execution(result.execution_id).status is ExecutionStatus.SUCCEEDED
    assert "guarded_shell_executed" in event_types(conn)
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_escalate_network_approved_executes(tmp_path: Path):
    conn = new_conn()
    _runtime, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions, waiter=resolving_waiter(conn, db, outcome="approved"), retry_policy=retry_policy_from_config())

    result = runtime.execute(sh_connector(tmp_path), _version_network(), CONTEXT,
                             operation_key="approved-network")

    assert result.decision == "ESCALATE"
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.approval_id is not None
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_escalate_network_rejected_never_spawns(tmp_path: Path):
    conn = new_conn()
    _runtime, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions, waiter=resolving_waiter(conn, db, outcome="rejected"), retry_policy=retry_policy_from_config())

    with pytest.raises(ExecutionRejectedError):
        runtime.execute(sh_connector(tmp_path), _version_network(), CONTEXT,
                        operation_key="rejected-network")

    events = event_types(conn)
    assert "escalation_resolved" in events
    assert "execution_recorded" not in events
    assert "guarded_shell_execution_started" not in events
    conn.commit()
    assert verify_audit_chain(conn).valid is True
