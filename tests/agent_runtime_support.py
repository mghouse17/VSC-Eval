"""Shared builders for agent-runtime tests.

Wires a real ``DatabaseService`` + ``ExecutionService`` + guarded connectors over
one shared SQLite connection (as production would), plus deterministic approval
waiters (an operator that resolves the single pending approval on the first poll,
and a clock-driven timeout waiter). No mocks of the governed path.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Callable

from voscus.agent_runtime import (
    AgentRuntime,
    ApprovalWaiter,
    FilesystemRuntimeConnector,
    RuntimeContext,
    ShellRuntimeConnector,
)
from voscus.capabilities import ActorIdentity
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files.git_inspector import GitInspector
from tests.guarded_files_support import make_config as fs_make_config
from tests.guarded_files_support import not_a_repo_runner
from tests.guarded_shell_support import PYEXE
from tests.guarded_shell_support import make_config as sh_make_config
from voscus.retry_policy import retry_policy_from_config

ACTOR = ActorIdentity(actor_type="agent", actor_id="agent-1")
CONTEXT = RuntimeContext(actor=ACTOR)


def new_conn(tmp_path: Path | None = None) -> sqlite3.Connection:
    """An initialized DB connection (file-backed when tmp_path is given)."""
    target = str(tmp_path / "voscus.db") if tmp_path is not None else ":memory:"
    conn = connect_db(target)
    initialize_db(conn)
    return conn


def make_runtime(
    conn: sqlite3.Connection, *, waiter: ApprovalWaiter | None = None
) -> tuple[AgentRuntime, DatabaseService, ExecutionService]:
    """Build a runtime over one shared connection."""
    db = DatabaseService(conn)
    executions = ExecutionService(conn)
    runtime = AgentRuntime(db, executions, waiter=waiter, retry_policy=retry_policy_from_config())
    return runtime, db, executions


def fs_connector(
    workspace: Path, *, runner: Callable = not_a_repo_runner,
    policy_provider=None, registry=None, config=None,
) -> FilesystemRuntimeConnector:
    """A FilesystemRuntimeConnector over a temp workspace with an injected git runner."""
    return FilesystemRuntimeConnector(
        config or fs_make_config(workspace),
        git_inspector=GitInspector(runner),
        policy_provider=policy_provider,
        registry=registry,
    )


def sh_connector(
    workspace: Path, *, runner: Callable = None, allowed=None,
    policy_provider=None, registry=None, config=None,
) -> ShellRuntimeConnector:
    """A ShellRuntimeConnector over a temp workspace with the interpreter allowlisted."""
    if config is None:
        allowed = allowed if allowed is not None else {os.path.normcase(PYEXE): None}
        config = sh_make_config(workspace, allowed_executables=allowed)
    kwargs = {"config": config, "policy_provider": policy_provider, "registry": registry}
    if runner is not None:
        kwargs["git_inspector"] = GitInspector(runner)
    return ShellRuntimeConnector(**kwargs)


def resolving_waiter(
    conn: sqlite3.Connection, db: DatabaseService, *, outcome: str,
    reason: str = "operator decision", reviewed_by: str = "approver-1",
) -> ApprovalWaiter:
    """Waiter whose sleep resolves the single pending approval exactly once.

    Simulates the operator acting during the wait: the first read sees PENDING,
    the sleep resolves it, the next read sees the terminal status.
    """
    state = {"resolved": False}

    def sleep(_seconds: float) -> None:
        if state["resolved"]:
            return
        pending = db.list_pending_approvals()
        assert pending, "no pending approval available to resolve"
        db.resolve_approval(
            approval_id=pending[0]["escalation_id"], outcome=outcome,
            reason=reason, reviewed_by=reviewed_by,
            # Mirrors the authenticated operator API. Authorization refuses
            # cli_self_asserted / api_self_asserted, so a fixture that used the
            # default would be approving through a path no execution may use.
            identity_source="api_authenticated",
        )
        state["resolved"] = True

    return ApprovalWaiter(conn, sleep=sleep)


def timeout_waiter(conn: sqlite3.Connection) -> ApprovalWaiter:
    """Waiter that never sees a resolution and hits the deadline immediately."""
    ticks = iter([0.0, 10.0**9])

    def clock() -> float:
        try:
            return next(ticks)
        except StopIteration:
            return 10.0**9

    return ApprovalWaiter(conn, clock=clock, sleep=lambda _s: None)


def event_types(conn: sqlite3.Connection) -> list[str]:
    return [
        row[0]
        for row in conn.execute("SELECT event_type FROM audit_log ORDER BY rowid").fetchall()
    ]
