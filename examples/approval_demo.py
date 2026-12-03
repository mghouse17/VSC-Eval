#!/usr/bin/env python
"""End-to-end demo of the Voscus Approval Lifecycle API.

A governed agent proposes a **destructive** operation (a recursive directory delete).
Voscus escalates it and the agent's ``AgentRuntime`` blocks, waiting for a human. An
operator then uses the real HTTP Approval API to list the pending approval, inspect its
full governance detail (deterministic human summary, matched policy rules, blast radius,
repository context, expiration, history), and resolve it — first **approving** (the
delete then executes) and then, for a second operation, **rejecting** (the delete never
executes).

Reuses only shipped infrastructure: the ``/approvals`` routes over ``DatabaseService``
(the audited compare-and-swap), the ``AgentRuntime`` + ``ApprovalWaiter`` resume path,
the ``guarded_files`` connector, and the shared hash-chained audit log. No second
approval system.

Run:  python examples/approval_demo.py
"""

from __future__ import annotations

import json
import sys
import threading
from uuid import uuid4
import time
from pathlib import Path
from tempfile import TemporaryDirectory

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from voscus.agent_runtime import (  # noqa: E402
    AgentRuntime,
    ExecutionRejectedError,
    FilesystemRuntimeConnector,
    RuntimeContext,
)
from voscus.app import create_app  # noqa: E402
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.config import Config  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.execution_service import ExecutionService  # noqa: E402
from voscus.db.service import DatabaseService  # noqa: E402
from voscus.db.store import connect_db  # noqa: E402
from voscus.guarded_files.config import GuardedFilesystemConfig  # noqa: E402
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation  # noqa: E402
from voscus.retry_policy import retry_policy_from_config
# pylint: enable=wrong-import-position

_FS_POLICY = str(_REPO_ROOT / "policies" / "filesystem.yaml")
_ADMIN_KEY = "demo-operator-key"
_HEADERS = {"X-Voscus-Admin-Key": _ADMIN_KEY}
AGENT = ActorIdentity(actor_type="agent", actor_id="acme-agent")
CONTEXT = RuntimeContext(actor=AGENT)


def _tune(conn) -> None:
    """WAL + busy timeout so the agent connection and the operator API connection to the
    same on-disk DB never trip over a transient lock (realistic: the agent process and
    the operator API are separate connections)."""
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")


def _delete_request(target: str) -> FilesystemActionRequest:
    return FilesystemActionRequest(
        operation=FilesystemOperation.DELETE, path=target, recursive=True
    )


def _run_agent(db_path: str, fs_config, request, holder: dict) -> threading.Thread:
    """Run one governed operation in a background thread.

    The agent owns its OWN SQLite connection (created and closed in this thread — SQLite
    connections are single-thread), mirroring a real separate agent process. It blocks
    in ApprovalWaiter until the operator resolves the approval through the HTTP API.
    """
    def _target() -> None:
        conn = connect_db(db_path)
        _tune(conn)
        try:
            runtime = AgentRuntime(
                DatabaseService(conn), ExecutionService(conn),
                executor_id="approval-demo", approval_timeout=20, approval_poll_interval=0.2,
                retry_policy=retry_policy_from_config(),
            )
            holder["result"] = runtime.execute(FilesystemRuntimeConnector(fs_config),
                                                request, CONTEXT,
                                                operation_key=f"approval-demo-{uuid4()}")
        except Exception as exc:  # pylint: disable=broad-except
            holder["error"] = exc
        finally:
            conn.close()

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    return thread


def _wait_for_pending(client, holder: dict, *, timeout: float = 15.0) -> str:
    """Poll GET /approvals until the agent's escalation appears; return its id."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if holder.get("error") is not None:
            raise RuntimeError(f"agent thread failed: {holder['error']!r}")
        resp = client.get("/approvals", headers=_HEADERS)
        approvals = resp.get_json().get("approvals", [])
        if approvals:
            return approvals[0]["approval_id"]
        time.sleep(0.1)
    raise TimeoutError("no pending approval appeared")


def _print_detail(client, approval_id: str) -> dict:
    detail = client.get(f"/approvals/{approval_id}", headers=_HEADERS).get_json()
    print("  --- operator review (GET /approvals/{id}) ---")
    for line in detail["human_summary"].splitlines():
        print(f"    {line}")
    print(f"    matched rules : {detail['decision_context']['matched_rules']}")
    print(f"    blast radius  : scope={detail['blast_radius'].get('scope')} "
          f"reversible={detail['reversibility'].get('reversible')}")
    print(f"    repository    : {detail['repository_context'].get('resource')}")
    print(f"    expiration    : expires_at={detail['expiration']['expires_at']} "
          f"expired={detail['expiration']['expired']}")
    print(f"    history       : {[h['event'] for h in detail['history']]}")
    print(f"    schema_version: {detail['approval_schema_version']}")
    return detail


def main() -> int:  # pylint: disable=too-many-locals,too-many-statements
    with TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        workspace = Path(tmp)
        for name in ("reports", "cache"):
            (workspace / name).mkdir()
            (workspace / name / "data.txt").write_text("important\n")
        db_path = str(workspace / "voscus.db")

        class Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
            VOSCUS_DB_PATH = db_path
            VOSCUS_OPERATOR_KEYS = {_ADMIN_KEY: "demo-operator"}
            VOSCUS_CURSOR_SIGNING_KEY = "demo-cursor-signing-key-0123456789abcdef"

        app = create_app(Cfg)  # operator side: the real HTTP API
        _tune(app.config["VOSCUS_DB_SERVICE"].connection)
        client = app.test_client()
        fs_config = GuardedFilesystemConfig.for_workspace(
            str(workspace), policy_path=Path(_FS_POLICY)
        )
        transcript: list[str] = []

        print("=" * 72)
        print("1. Agent proposes a destructive recursive delete of reports/ -> ESCALATE")
        holder: dict = {}
        thread = _run_agent(db_path, fs_config, _delete_request("reports"), holder)
        approval_id = _wait_for_pending(client, holder)
        print(f"   approval appeared: {approval_id}  (agent is blocked, waiting)")
        transcript.append(json.dumps(_print_detail(client, approval_id)))

        print("   operator APPROVES (POST /approvals/{id}/approve)")
        # No `reviewer` field: the reviewer IS the authenticated principal
        # behind _HEADERS. A name the caller could type is not provenance, and
        # the route rejects it (audit Gate 1 item 2).
        resp = client.post(f"/approvals/{approval_id}/approve",
                           json={"reason": "reviewed, safe to delete"},
                           headers=_HEADERS)
        transcript.append(resp.get_data(as_text=True))
        print(f"   approve -> HTTP {resp.status_code}, status={resp.get_json()['status']}")
        thread.join(timeout=20)
        result = holder.get("result")
        status = result.execution_status.value if result else holder.get("error")
        print(f"   agent resumed: execution_status={status}")
        print(f"   reports/ deleted (executed): {not (workspace / 'reports').exists()}")

        print("=" * 72)
        print("2. Agent proposes a destructive recursive delete of cache/ -> ESCALATE")
        holder2: dict = {}
        thread2 = _run_agent(db_path, fs_config, _delete_request("cache"), holder2)
        approval_id2 = _wait_for_pending(client, holder2)
        print(f"   approval appeared: {approval_id2}")
        print("   operator REJECTS (POST /approvals/{id}/reject)")
        resp = client.post(f"/approvals/{approval_id2}/reject",
                           json={"reason": "not approved"},
                           headers=_HEADERS)
        transcript.append(resp.get_data(as_text=True))
        print(f"   reject -> HTTP {resp.status_code}, status={resp.get_json()['status']}")
        thread2.join(timeout=20)
        rejected = isinstance(holder2.get("error"), ExecutionRejectedError)
        print(f"   agent raised ExecutionRejectedError: {rejected}")
        print(f"   cache/ still present (NOT executed): {(workspace / 'cache').exists()}")

        print("=" * 72)
        print("Audit trail + safety checks")
        db_conn = app.config["VOSCUS_DB_SERVICE"].connection
        verification = verify_audit_chain(db_conn)
        counts: dict[str, int] = {}
        for (event_type,) in db_conn.execute("SELECT event_type FROM audit_log").fetchall():
            counts[event_type] = counts.get(event_type, 0) + 1
        for event_type in sorted(counts):
            if event_type.startswith(("escalation", "approval", "human")):
                print(f"    {event_type:<28} x{counts[event_type]}")
        print(f"  hash chain valid: {verification.valid} ({verification.checked_count} events)")
        leak = any(_ADMIN_KEY in entry for entry in transcript)
        print(f"  operator key present in any response: {leak}")

        ok = (
            verification.valid
            and not (workspace / "reports").exists()
            and (workspace / "cache").exists()
            and rejected
            and not leak
        )
        app.config["VOSCUS_DB_SERVICE"].close()
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
