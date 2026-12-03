#!/usr/bin/env python
"""End-to-end demo of the Voscus execution workflow over the live API + SDK.

Runs the REAL Voscus server in-process on an ephemeral 127.0.0.1 port and drives
the full execution lifecycle with a real ``VoscusClient`` over HTTP:

    submit action -> decision -> create execution -> authorize -> start
    -> complete (SUCCEEDED)  /  fail (FAILED)  -> get final execution

Scenarios:
  1. Successful execution (create -> authorize -> start -> complete -> get).
  2. Failed execution (... -> fail -> get).
  3. Idempotent create (same Idempotency-Key replays the original; 201 then 200).
  4. State-machine guardrail (an illegal transition is rejected with a typed 409).
  Plus a read-only operator view of run 1 via the shipped `voscus executions get` CLI.

Run:  ./.venv/Scripts/python examples/execution_workflow_demo.py

The decision -> execution handoff is fully API-driven: ``POST /decisions`` returns
the server-assigned ``action_id`` and ``decision_id`` (parsed onto
``EvaluationResponse``), which the demo passes straight to
``POST /actions/{action_id}/executions``. Every step goes through the real SDK
client over HTTP; only the final operator-view step uses the shipped
``voscus executions get`` CLI (a legitimate read-only database tool).
"""

from __future__ import annotations

import logging
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

# Make the demo runnable directly (python examples/execution_workflow_demo.py) from
# any working directory: put the repo's src/ on the path and resolve the shipped
# policy against the repo root rather than the current directory.
_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from werkzeug.serving import make_server  # noqa: E402

from voscus import cli  # noqa: E402
from voscus.app import create_app  # noqa: E402
from voscus.config import Config  # noqa: E402
from voscus_sdk import VoscusClient  # noqa: E402
from voscus_sdk.exceptions import (  # noqa: E402
    VoscusExecutionLeaseError,
    VoscusExecutionTransitionError,
)
from voscus_sdk.identifiers import generate_idempotency_key  # noqa: E402
from voscus_sdk.models.executions import (  # noqa: E402
    ExecutionCreateRequest,
    ExecutionLease,
    ExecutionResultRequest,
)
# pylint: enable=wrong-import-position

DEMO_KEY = "demo-agent-key"
DEMO_AGENT = "demo-agent"
_POLICY_PATH = str(_REPO_ROOT / "policies" / "default.yaml")


def _action(target_resource: str, goal: str) -> dict[str, Any]:
    """A benign code_write / repository action (ALLOW/WARN under default.yaml)."""
    return {
        "agent_id": DEMO_AGENT,
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": target_resource,
        "context": {"goal": goal, "plan": None, "environment": "staging"},
        "permissions": {"roles": ["engineer"], "can_override": False, "requires_approval": False},
        "reversibility": {"is_reversible": True, "difficulty": "easy", "time_estimate": None},
        "payload": {},
    }


def _start_server(db_path: Path):
    """Start the real Flask app on an ephemeral port; return (server, thread, base_url)."""

    class DemoConfig(Config):
        """Config for the in-process demo server (temp DB, one demo agent key)."""

        TESTING = True
        VOSCUS_AGENT_KEYS = {DEMO_KEY: DEMO_AGENT}
        VOSCUS_ADMIN_KEY = "demo-admin-key"
        VOSCUS_POLICY_PATH = _POLICY_PATH
        VOSCUS_DB_PATH = str(db_path)
        MAX_CONTENT_LENGTH = 1_048_576

    holder: dict[str, Any] = {}
    ready = threading.Event()
    failure: dict[str, BaseException] = {}

    def _serve() -> None:
        try:
            # create_app opens the single SQLite connection HERE, in this thread,
            # and the server runs single-threaded — connection affinity holds.
            app = create_app(DemoConfig)
            server = make_server("127.0.0.1", 0, app, threaded=False)
            holder["server"] = server
            holder["port"] = server.server_port
            ready.set()
            server.serve_forever()
        except BaseException as exc:  # pylint: disable=broad-exception-caught
            failure["exc"] = exc
            ready.set()

    thread = threading.Thread(target=_serve, name="voscus-demo-server", daemon=True)
    thread.start()
    if not ready.wait(timeout=15):
        raise RuntimeError("demo server did not start in time")
    if "exc" in failure:
        raise failure["exc"]
    return holder["server"], thread, f"http://127.0.0.1:{holder['port']}"


def _step(label: str, detail: str = "") -> None:
    print(f"  {label:<20} {detail}".rstrip())


def _submit_and_prepare(client: VoscusClient, target: str, goal: str) -> tuple[str, str]:
    """Submit an action and return its server-assigned (action_id, decision_id),
    taken straight from the decision response. Raises if the decision would block
    execution, or if the ids are unexpectedly absent."""
    decision = client.decisions.create(
        _action(target, goal), idempotency_key=generate_idempotency_key()
    )
    _step("decision", f"{decision.decision.value}  (request_id={decision.request_id})")
    if decision.decision.value in ("BLOCK", "ESCALATE"):
        raise RuntimeError(
            f"decision {decision.decision.value} cannot proceed to a simple execution "
            "(BLOCK = denied; ESCALATE = needs a human approval first)"
        )
    if not decision.action_id or not decision.decision_id:
        raise RuntimeError("decision response did not include action_id/decision_id")
    _step("resolved ids",
          f"action={decision.action_id}  decision={decision.decision_id}  [via API]")
    return decision.action_id, decision.decision_id


def _create_authorize_start(
    client: VoscusClient, action_id: str, decision_id: str
) -> tuple[str, ExecutionLease]:
    """create -> authorize -> claim a lease -> start; print each server-confirmed status.

    Every live transition after authorize is fenced by the worker lease, so the
    execution id and the lease travel together. Returns (execution_id, lease).
    """
    execution = client.executions.create(
        action_id,
        ExecutionCreateRequest(
            executor_type="claude_code", executor_id="demo-tool", decision_id=decision_id
        ),
        idempotency_key=generate_idempotency_key(),
    )
    _step("created", execution.status.value)
    execution = client.executions.authorize(execution.execution_id)
    _step("authorized", execution.status.value)
    lease = client.executions.claim(execution.execution_id, lease_owner="demo-tool")
    _step("lease claimed", f"fencing_token={lease.fencing_token}")
    execution = client.executions.start(execution.execution_id, lease=lease)
    _step("started", execution.status.value)
    return execution.execution_id, lease


def run_success(client: VoscusClient) -> str:
    print("\n=== Run 1: successful execution ===")
    action_id, decision_id = _submit_and_prepare(
        client, "repo:org/demo/pull/1", "Update the README"
    )
    execution_id, lease = _create_authorize_start(client, action_id, decision_id)
    execution = client.executions.complete(
        execution_id,
        ExecutionResultRequest(
            succeeded=True, result_summary="README updated", result_reference="commit:abc123"
        ),
        lease=lease,
    )
    _step("completed", execution.status.value)
    final = client.executions.get(execution_id)
    _step("final (GET)", f"{final.status.value}  summary={final.result_summary!r}")
    return execution_id


def run_failure(client: VoscusClient) -> None:
    print("\n=== Run 2: failed execution ===")
    action_id, decision_id = _submit_and_prepare(
        client, "repo:org/demo/pull/2", "Bump a dependency"
    )
    execution_id, lease = _create_authorize_start(client, action_id, decision_id)
    execution = client.executions.fail(
        execution_id, lease=lease, failure_code="tool_error",
        failure_summary="dependency bump broke the build",
    )
    _step("failed", execution.status.value)
    final = client.executions.get(execution_id)
    _step("final (GET)", f"{final.status.value}  failure_code={final.failure_code!r}")


def run_idempotency(client: VoscusClient) -> None:
    """Show that create is idempotent: the same Idempotency-Key replays the original
    execution (201 the first time, 200 on replay) instead of making a duplicate."""
    print("\n=== Run 3: idempotent create (safe retries) ===")
    action_id, decision_id = _submit_and_prepare(
        client, "repo:org/demo/pull/3", "Rename a module"
    )
    request = ExecutionCreateRequest(
        executor_type="claude_code", executor_id="demo-tool", decision_id=decision_id
    )
    key = generate_idempotency_key()
    first = client.executions.create(action_id, request, idempotency_key=key)
    _step("create #1", f"HTTP {first.meta.status_code}  id={first.execution_id}")
    replay = client.executions.create(action_id, request, idempotency_key=key)
    _step("create #2 (replay)", f"HTTP {replay.meta.status_code}  id={replay.execution_id}")
    _step("same execution?", "yes" if replay.execution_id == first.execution_id else "NO")


def run_guardrail(client: VoscusClient) -> None:
    """Show the state machine refusing to skip authorization: a worker cannot claim a
    lease on a PENDING execution, so it can never start or complete unapproved work."""
    print("\n=== Run 4: state-machine guardrail (invalid transition rejected) ===")
    action_id, decision_id = _submit_and_prepare(
        client, "repo:org/demo/pull/4", "Delete a branch"
    )
    execution = client.executions.create(
        action_id,
        ExecutionCreateRequest(
            executor_type="claude_code", executor_id="demo-tool", decision_id=decision_id
        ),
        idempotency_key=generate_idempotency_key(),
    )
    _step("created", execution.status.value)
    try:
        # A worker can't take a lease on work nobody has authorized, so it can
        # never reach start/complete for it.
        client.executions.claim(execution.execution_id, lease_owner="demo-tool")
        _step("unexpected", "server allowed an invalid transition!")
    except (VoscusExecutionLeaseError, VoscusExecutionTransitionError) as exc:
        _step("rejected (expected)", f"{exc.code}  (HTTP {exc.status_code})")
    still = client.executions.get(execution.execution_id)
    _step("state after (GET)", still.status.value)


def inspect_via_cli(db_path: Path, execution_id: str) -> None:
    """Operator's read-only view of the same record via the shipped CLI."""
    print("\n=== Operator CLI: voscus executions get (read-only) ===")
    print(f"  $ voscus executions get {execution_id} --db <demo.db> --json")
    cli.main(["executions", "get", execution_id, "--db", str(db_path), "--json"])


def main() -> int:
    # Quiet werkzeug's per-request access log so the demo transcript stays clean.
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    # ignore_cleanup_errors: on Windows the server thread's DB connection (thread-
    # affine, cannot be closed from here) keeps demo.db open until the process
    # exits, which would otherwise make the temp-dir delete raise.
    with tempfile.TemporaryDirectory(prefix="voscus-demo-", ignore_cleanup_errors=True) as tmp_dir:
        db_path = Path(tmp_dir) / "demo.db"
        server = thread = None
        try:
            server, thread, base_url = _start_server(db_path)
            print(f"Live Voscus server running at {base_url}")
            with VoscusClient(api_key=DEMO_KEY, base_url=base_url, max_retries=0) as client:
                success_id = run_success(client)
                run_failure(client)
                run_idempotency(client)
                run_guardrail(client)
                inspect_via_cli(db_path, success_id)
            print("\nDemo complete -- execution workflow verified end-to-end over "
                  "the live API + SDK.")
            return 0
        except Exception as exc:  # pylint: disable=broad-except
            print(f"\nDemo FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        finally:
            if server is not None:
                server.shutdown()
            if thread is not None:
                thread.join(timeout=5)


if __name__ == "__main__":
    sys.exit(main())
