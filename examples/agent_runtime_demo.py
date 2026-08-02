#!/usr/bin/env python
"""End-to-end demo of the Voscus agent runtime (in-process governed execution).

An agent performs guarded filesystem and shell operations through a single
``AgentRuntime``. Every operation is evaluated and its decision **persisted**
before any side effect; ALLOW/WARN execute automatically; a destructive
ESCALATE pauses for a human approval (rejected → never runs; approved →
executes); the whole thing leaves one tamper-evident, hash-chained audit trail.

Reuses only shipped infrastructure — ``DatabaseService`` (decision persistence),
``ExecutionService`` (execution lifecycle), the ``guarded_files`` / ``guarded_shell``
connectors, and the shared audit chain. No second engine, approval system, or
audit pipeline; no HTTP server.

Run:  python examples/agent_runtime_demo.py
"""

from __future__ import annotations

import os
import sys
import tempfile
from uuid import uuid4
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from voscus.agent_runtime import (  # noqa: E402
    AgentRuntime,
    ApprovalWaiter,
    ExecutionRejectedError,
    FilesystemRuntimeConnector,
    RuntimeContext,
    ShellRuntimeConnector,
)
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.execution_service import ExecutionService  # noqa: E402
from voscus.db.service import DatabaseService  # noqa: E402
from voscus.db.store import connect_db, initialize_db  # noqa: E402
from voscus.guarded_files.config import GuardedFilesystemConfig  # noqa: E402
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation  # noqa: E402
from voscus.guarded_shell.config import GuardedShellConfig  # noqa: E402
from voscus.guarded_shell.models import ShellActionRequest  # noqa: E402
# pylint: enable=wrong-import-position

_FS_POLICY = str(_REPO_ROOT / "policies" / "filesystem.yaml")
_SH_POLICY = str(_REPO_ROOT / "policies" / "shell.yaml")
AGENT = ActorIdentity(actor_type="agent", actor_id="demo-agent")
CONTEXT = RuntimeContext(actor=AGENT)


def _operator_waiter(conn, db: DatabaseService, *, outcome: str) -> ApprovalWaiter:
    """A waiter whose 'poll sleep' is the operator resolving the pending approval.

    In production the operator runs ``voscus approvals approve|reject <id>`` in a
    separate process; here we resolve inline (the same ``resolve_approval`` call
    the CLI makes) so the demo is single-process and deterministic.
    """
    done = {"resolved": False}

    def operator_acts(_seconds: float) -> None:
        if done["resolved"]:
            return
        pending = db.list_pending_approvals()
        escalation_id = pending[0]["escalation_id"]
        print(f"    [operator] resolving escalation {escalation_id} -> {outcome}")
        db.resolve_approval(
            approval_id=escalation_id, outcome=outcome,
            reason=f"demo operator {outcome}", reviewed_by="operator-1",
            # What the authenticated /approvals API records. Authorization
            # refuses cli_self_asserted / api_self_asserted, so resolving any
            # other way produces an approval no execution is allowed to spend.
            identity_source="api_authenticated",
        )
        done["resolved"] = True

    return ApprovalWaiter(conn, sleep=operator_acts)


def _print_result(label: str, result) -> None:
    print(f"  {label}: decision={result.decision} status={result.execution_status.value}")
    print(f"    action={result.action_id}  decision={result.decision_id}")
    print(f"    approval={result.approval_id}  execution={result.execution_id}")
    print(f"    capability={result.capability_id}")


def _run(db, executions, connector, request, *, operator: str | None = None):
    """Execute one governed operation, optionally with an operator resolving the escalation."""
    waiter = _operator_waiter(executions.connection, db, outcome=operator) if operator else None
    runtime = AgentRuntime(db, executions, waiter=waiter, executor_id="demo-runtime")
    return runtime.execute(
        connector, request, CONTEXT, operation_key=f"demo-{uuid4()}"
    )


def main() -> int:  # pylint: disable=too-many-locals,too-many-statements
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        (workspace / "src").mkdir()
        (workspace / "src" / "app.py").write_text("print('hello')\n")
        (workspace / "src" / "util.py").write_text("x = 1\n")
        (workspace / "build").mkdir()
        (workspace / "build" / "out.o").write_text("artifact\n")

        db_path = workspace / "voscus.db"
        conn = connect_db(str(db_path))
        initialize_db(conn)
        db = DatabaseService(conn)
        executions = ExecutionService(conn)

        interpreter = os.path.realpath(sys.executable)
        fs_config = GuardedFilesystemConfig.for_workspace(
            str(workspace), policy_path=Path(_FS_POLICY)
        )
        sh_config = GuardedShellConfig.for_workspace(
            str(workspace), policy_path=Path(_SH_POLICY),
            allowed_executables={os.path.normcase(interpreter): None},
        )
        files = FilesystemRuntimeConnector(fs_config)
        shell = ShellRuntimeConnector(sh_config)

        print("=" * 70)
        print("1. Normal repository edit - write README.md (auto-executes)")
        result = _run(db, executions, files, FilesystemActionRequest(
            operation=FilesystemOperation.WRITE, path="README.md",
            content="# Demo project\n",
        ))
        _print_result("write README.md", result)
        print(f"    README.md exists: {(workspace / 'README.md').exists()}")

        print("=" * 70)
        print("2. Trusted shell command - interpreter --version (auto-executes)")
        result = _run(db, executions, shell, ShellActionRequest(
            executable=interpreter, arguments=("--version",),
        ))
        _print_result("shell --version", result)

        print("=" * 70)
        print("3. Destructive recursive delete of src/ - ESCALATES, operator REJECTS")
        try:
            _run(db, executions, files, FilesystemActionRequest(
                operation=FilesystemOperation.DELETE, path="src", recursive=True,
            ), operator="rejected")
            print("  ERROR: the delete should not have executed")
        except ExecutionRejectedError as exc:
            print(f"  blocked: {exc.code} (approval {exc.approval_id})")
        print(f"    src/ still present: {(workspace / 'src').exists()}  "
              f"(files intact: {(workspace / 'src' / 'app.py').exists()})")

        print("=" * 70)
        print("4. Recursive delete of build/ - ESCALATES, operator APPROVES (executes)")
        result = _run(db, executions, files, FilesystemActionRequest(
            operation=FilesystemOperation.DELETE, path="build", recursive=True,
        ), operator="approved")
        _print_result("delete build/ (approved)", result)
        print(f"    build/ removed: {not (workspace / 'build').exists()}")

        print("=" * 70)
        print("Audit trail")
        conn.commit()
        verification = verify_audit_chain(conn)
        event_counts: dict[str, int] = {}
        for (event_type,) in conn.execute("SELECT event_type FROM audit_log").fetchall():
            event_counts[event_type] = event_counts.get(event_type, 0) + 1
        for event_type in sorted(event_counts):
            print(f"    {event_type:<38} x{event_counts[event_type]}")
        print(f"  hash chain valid: {verification.valid} "
              f"({verification.checked_count} events)")
        decisions = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        rows = conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0]
        print(f"  persisted decisions: {decisions}   executions: {rows} "
              "(the rejected delete created a decision but no execution)")
        conn.close()
        return 0 if verification.valid else 1


if __name__ == "__main__":
    sys.exit(main())
