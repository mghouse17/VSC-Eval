"""In-container smoke check for the production image (audit P1-02).

The audit found the Dockerfile on ``python:3.12-slim`` while core called
``uuid.uuid7()`` (3.14+), meaning the deployed image could not mint a single
canonical identifier — and no test would have caught it, because the suite ran
on a local 3.14 interpreter. This module runs INSIDE the built image and
exercises the paths that were broken, so the same class of defect fails the
build instead of shipping.

Scope is deliberate. It drives:

* ``AgentRuntime`` directly for one guarded filesystem operation — the canonical
  governed path;
* the already-live ``/decisions`` and ``/executions`` HTTP routes.

It does **not** introduce a guarded-operation HTTP endpoint. Exposing filesystem,
shell or Git mutation over HTTP is a product decision that remains out of scope,
and a smoke test must not be the thing that quietly creates that surface.

Exit code 0 means every check passed; any failure raises and exits non-zero.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import traceback
from pathlib import Path


def _check(label: str, fn) -> None:
    try:
        fn()
    except Exception:  # pylint: disable=broad-except
        print(f"FAIL  {label}", flush=True)
        traceback.print_exc()
        raise
    print(f"ok    {label}", flush=True)


def check_interpreter() -> None:
    """The image interpreter must satisfy the supported floor."""
    assert sys.version_info >= (3, 12), sys.version_info


def check_identifier_generation() -> None:
    """The exact call that was broken: a canonical domain identifier."""
    from voscus.domain_model.common import new_id  # noqa: PLC0415

    value = new_id()
    assert len(value) == 36, value
    import uuid  # noqa: PLC0415

    assert uuid.UUID(value).version == 7, value


def check_migrations_and_audit_chain(db_path: str) -> None:
    from voscus.db.audit_hash import verify_audit_chain  # noqa: PLC0415
    from voscus.db.store import connect_db, initialize_db  # noqa: PLC0415

    conn = connect_db(db_path)
    try:
        initialize_db(conn)
        versions = {
            row[0] for row in conn.execute("SELECT version FROM schema_migrations")
        }
        import voscus.db as voscus_db  # noqa: PLC0415

        migrations = Path(voscus_db.__file__).parent / "migrations"
        expected = {p.stem for p in migrations.glob("*.sql")}
        assert expected, f"no migrations found under {migrations}"
        assert versions == expected, sorted(expected - versions)
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


def check_decision_and_execution_routes(db_path: str) -> None:
    """Drive the live HTTP surface: create a decision, then an execution."""
    from voscus.app import create_app  # noqa: PLC0415
    from voscus.config import Config  # noqa: PLC0415

    app = create_app(Config)
    client = app.test_client()

    health = client.get("/health")
    assert health.status_code == 200, health.status_code
    assert health.get_json()["policy"]["loaded"] is True

    body = {
        "action": {
            "agent_id": "smoke-agent",
            "action_type": "code_write",
            "execution_scope": "repository",
            "target_system": "github",
            "target_resource": "repo:smoke/smoke",
            "context": {
                "goal": "container smoke",
                "plan": None,
                "environment": "staging",
            },
            "permissions": {
                "roles": ["engineer"],
                "can_override": False,
                "requires_approval": False,
            },
            "reversibility": {
                "is_reversible": True,
                "difficulty": "easy",
                "time_estimate": None,
            },
            "payload": {},
        }
    }
    resp = client.post(
        "/decisions",
        json=body,
        headers={
            "Authorization": "Bearer smoke-key",
            "Idempotency-Key": "container-smoke-decision-v1",
        },
    )
    assert resp.status_code == 200, (resp.status_code, resp.get_data(as_text=True))
    decision = resp.get_json()
    action_id = decision["action_id"]
    decision_id = decision["decision_id"]
    assert action_id and decision_id

    created = client.post(
        f"/actions/{action_id}/executions",
        json={
            "decision_id": decision_id,
            "executor_type": "container_smoke",
            "executor_id": "smoke",
        },
        headers={
            "Authorization": "Bearer smoke-key",
            "Idempotency-Key": "container-smoke-execution-v1",
        },
    )
    assert created.status_code in (200, 201), (
        created.status_code,
        created.get_data(as_text=True),
    )
    execution_id = created.get_json()["execution_id"]

    fetched = client.get(
        f"/executions/{execution_id}",
        headers={"Authorization": "Bearer smoke-key"},
    )
    assert fetched.status_code == 200, fetched.status_code
    assert fetched.get_json()["status"] == "pending"


def check_guarded_filesystem_via_runtime(db_path: str, workspace: str) -> None:
    """One guarded filesystem operation through AgentRuntime.

    AgentRuntime is the canonical governed path: policy is evaluated, the
    decision is persisted, and only then does the connector touch the disk.
    """
    from voscus.agent_runtime import AgentRuntime  # noqa: PLC0415
    from voscus.agent_runtime.connectors import (  # noqa: PLC0415
        FilesystemRuntimeConnector,
    )
    from voscus.agent_runtime.models import RuntimeContext  # noqa: PLC0415
    from voscus.capabilities import ActorIdentity  # noqa: PLC0415
    from voscus.db.execution_service import ExecutionService  # noqa: PLC0415
    from voscus.db.service import DatabaseService  # noqa: PLC0415
    from voscus.guarded_files.config import GuardedFilesystemConfig  # noqa: PLC0415
    from voscus.db.store import connect_db, initialize_db  # noqa: PLC0415
    from voscus.retry_policy import retry_policy_from_config  # noqa: PLC0415

    conn = connect_db(db_path)
    try:
        initialize_db(conn)
        config = GuardedFilesystemConfig.from_config()
        # approval_timeout is deliberately tiny: this operation must be WARN
        # (a NEW file write, rule fs-warn-new-write) and execute without human
        # review. If a policy change ever makes it ESCALATE, the smoke must fail
        # in seconds rather than block CI for the 300s default.
        runtime = AgentRuntime(
            DatabaseService(conn), ExecutionService(conn),
            approval_timeout=5.0, approval_poll_interval=0.2,
            retry_policy=retry_policy_from_config(),
        )
        connector = FilesystemRuntimeConnector(config)
        actor = ActorIdentity(actor_type="agent", actor_id="smoke-agent")

        target = Path(workspace) / "smoke.txt"
        from voscus.guarded_files.models import (  # noqa: PLC0415
            FilesystemActionRequest,
            FilesystemOperation,
        )

        request = FilesystemActionRequest(
            operation=FilesystemOperation.WRITE,
            path=str(target),
            content=b"container smoke\n",
            # overwrite=False: policy rule fs-approval-overwrite ESCALATEs an
            # overwrite, and a container smoke run has no approver. A new-file
            # write is WARN (fs-warn-new-write) and executes.
            overwrite=False,
            create_parents=True,
        )
        result = runtime.execute(
            connector,
            request,
            RuntimeContext(actor=actor),
            operation_key="container-smoke-filesystem-write-v1",
        )
        assert result.decision in ("ALLOW", "WARN"), result.decision
        assert result.execution_status.value == "succeeded", result.execution_status
        assert target.read_bytes() == b"container smoke\n"
        assert result.action_id and result.decision_id and result.execution_id
    finally:
        conn.close()


def main() -> int:
    # ignore_cleanup_errors: on Windows the Flask app's SQLite handle is closed
    # by an atexit hook, which runs after this block. The container runs Linux,
    # where the unlink succeeds regardless; the flag keeps local runs clean
    # without weakening any check.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        db_path = str(Path(tmp) / "smoke.db")
        workspace = str(Path(tmp) / "ws")
        Path(workspace).mkdir(parents=True, exist_ok=True)

        # Every voscus import below is function-local, so setting the
        # environment HERE — before the first one runs — is what makes
        # Config read these values. Config parses VOSCUS_AGENT_KEYS at import
        # time into {api_key: agent_id}; assigning the raw string to a Config
        # subclass attribute would bypass that parsing and 500 at request time.
        os.environ["VOSCUS_DB_PATH"] = str(Path(tmp) / "routes.db")
        os.environ["VOSCUS_AGENT_KEYS"] = "smoke-agent=smoke-key"
        os.environ["VOSCUS_ADMIN_KEY"] = "smoke-admin-key"
        os.environ["VOSCUS_WORKSPACE_ROOT"] = workspace
        os.environ.setdefault("VOSCUS_POLICY_PATH", "/app/policies/default.yaml")

        _check("interpreter >= 3.12", check_interpreter)
        _check("canonical UUIDv7 identifier", check_identifier_generation)
        _check(
            "migrations apply + audit chain valid",
            lambda: check_migrations_and_audit_chain(db_path),
        )
        _check(
            "/decisions + /executions routes",
            lambda: check_decision_and_execution_routes(
                str(Path(tmp) / "routes.db")
            ),
        )
        _check(
            "guarded filesystem write via AgentRuntime",
            lambda: check_guarded_filesystem_via_runtime(
                str(Path(tmp) / "rt.db"), workspace
            ),
        )
    print(json.dumps({"container_smoke": "passed"}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
