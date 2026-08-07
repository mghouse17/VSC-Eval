"""Integration tests for the Approval Lifecycle API (/approvals)."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from voscus.app import create_app
from voscus.agent_runtime import (
    AgentRuntime,
    ExecutionRejectedError,
    FilesystemRuntimeConnector,
    RuntimeContext,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.agent_runtime_support import ACTOR
from tests.approvals_support import ADMIN_KEY, escalating_delete, headers, make_app, seed
from voscus.retry_policy import retry_policy_from_config


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


def test_list_requires_admin_auth():
    app = make_app()
    assert app.test_client().get("/approvals").status_code == 401


def test_resolve_requires_admin_auth():
    app = make_app()
    assert app.test_client().post("/approvals/x/approve").status_code == 401


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def test_list_returns_pending(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    resp = app.test_client().get("/approvals", headers=headers())
    assert resp.status_code == 200
    body = resp.get_json()
    ids = [a["approval_id"] for a in body["approvals"]]
    assert eid in ids
    assert body["approvals"][0]["status"] == "pending"
    assert "request_id" in body


def test_list_newest_first(tmp_path: Path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    older = seed(svc, tmp_path, request_id="r1", target="d1")
    newer = seed(svc, tmp_path, request_id="r2", target="d2")
    # created_at has 1s resolution, so backdate one row to make the ordering by time
    # unambiguous (the list is newest-first by created_at, tie-broken by id).
    svc.connection.execute(
        "UPDATE escalations SET created_at='2000-01-01 00:00:00' WHERE escalation_id=?",
        (older,),
    )
    svc.connection.commit()
    approvals = app.test_client().get("/approvals", headers=headers()).get_json()["approvals"]
    order = [a["approval_id"] for a in approvals]
    assert order.index(newer) < order.index(older)


def test_list_filter_by_agent(tmp_path: Path):
    app = make_app()
    seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    client = app.test_client()
    assert client.get("/approvals?agent=agent-1", headers=headers()).get_json()["approvals"]
    assert client.get("/approvals?agent=nobody", headers=headers()).get_json()["approvals"] == []


def test_list_filter_by_action_type_and_decision(tmp_path: Path):
    app = make_app()
    seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    client = app.test_client()
    assert client.get("/approvals?decision=ESCALATE", headers=headers()).get_json()["approvals"]
    assert client.get(
        "/approvals?action_type=does_not_exist", headers=headers()
    ).get_json()["approvals"] == []


def test_list_pagination_cursor(tmp_path: Path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    ids = {seed(svc, tmp_path, request_id=f"r{i}", target=f"d{i}") for i in range(3)}
    client = app.test_client()
    page1 = client.get("/approvals?limit=2", headers=headers()).get_json()
    assert len(page1["approvals"]) == 2
    assert page1["next_cursor"] is not None
    page2 = client.get(
        f"/approvals?limit=2&cursor={page1['next_cursor']}", headers=headers()
    ).get_json()
    seen = {a["approval_id"] for a in page1["approvals"]} | {
        a["approval_id"] for a in page2["approvals"]
    }
    assert ids <= seen  # every seeded approval is reachable across pages


def test_list_invalid_limit_and_cursor(tmp_path: Path):
    app = make_app()
    client = app.test_client()
    assert client.get("/approvals?limit=0", headers=headers()).status_code == 400
    assert client.get("/approvals?limit=abc", headers=headers()).status_code == 400
    assert client.get("/approvals?cursor=@@notbase64@@", headers=headers()).status_code == 400


# ---------------------------------------------------------------------------
# Retrieval
# ---------------------------------------------------------------------------


def test_get_detail_has_governance_sections(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["approval_schema_version"] == 1
    for section in (
        "human_summary", "technical_details", "requesting_agent", "session_objective",
        "decision_context", "risk_dimensions", "blast_radius", "reversibility",
        "repository_context", "expiration", "history",
    ):
        assert section in detail
    assert detail["decision_context"]["matched_rules"]  # triggered policy rules present
    assert detail["decision_context"]["facts_source"] == "connector_observed"
    assert detail["status"] == "pending"


def test_get_unknown_is_404():
    app = make_app()
    resp = app.test_client().get("/approvals/6fe08edc-7da2-40cd-b85a-0b07f3a6ee29", headers=headers())
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "approval_not_found"


def test_get_history_is_oldest_first(tmp_path: Path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = seed(svc, tmp_path)
    svc.resolve_approval(approval_id=eid, outcome="approved", reason="ok")
    history = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()["history"]
    assert [h["event"] for h in history] == ["escalation_created", "escalation_resolved"]


# ---------------------------------------------------------------------------
# Approve / reject / cancel
# ---------------------------------------------------------------------------


def test_approve_marks_approved_and_audits(tmp_path: Path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = seed(svc, tmp_path)
    resp = app.test_client().post(
        f"/approvals/{eid}/approve", json={"reason": "ok"}, headers=headers()
    )
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "approved"
    count = svc.connection.execute(
        "SELECT COUNT(*) c FROM audit_log WHERE escalation_id=? AND event_type='escalation_resolved'",
        (eid,),
    ).fetchone()["c"]
    assert count == 1


def test_duplicate_approve_is_idempotent(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    client = app.test_client()
    first = client.post(f"/approvals/{eid}/approve", json={}, headers=headers())
    second = client.post(f"/approvals/{eid}/approve", json={}, headers=headers())
    assert first.status_code == 200 and second.status_code == 200
    assert second.get_json()["status"] == "approved"


def test_conflicting_resolution_is_409(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    client = app.test_client()
    client.post(f"/approvals/{eid}/approve", json={}, headers=headers())
    resp = client.post(f"/approvals/{eid}/reject", json={}, headers=headers())
    assert resp.status_code == 409
    assert resp.get_json()["error"]["code"] == "approval_already_resolved"


def test_reject_marks_rejected(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    resp = app.test_client().post(
        f"/approvals/{eid}/reject", json={"reason": "no"}, headers=headers()
    )
    assert resp.status_code == 200 and resp.get_json()["status"] == "rejected"


def test_cancel_marks_cancelled(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    resp = app.test_client().post(
        f"/approvals/{eid}/cancel", json={"reason": "stop"}, headers=headers()
    )
    assert resp.status_code == 200 and resp.get_json()["status"] == "cancelled"
    # cancelled is terminal + distinct: review_outcome stays null (not a review verdict)
    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["status"] == "cancelled" and detail["review_outcome"] is None


def test_resolve_rejects_unknown_body_fields(tmp_path: Path):
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    resp = app.test_client().post(
        f"/approvals/{eid}/approve", json={"evil": 1}, headers=headers()
    )
    assert resp.status_code == 400


def test_resolve_rejects_a_caller_supplied_reviewer(tmp_path: Path):
    """A reviewer the caller can choose is not provenance (audit Gate 1 item 2).

    The route used to accept ``reviewer`` from the body and fall back to the
    principal only when it was absent — so the recorded reviewer was whatever
    the caller typed. The field is now an unsupported one and the approval is
    left pending.
    """
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    resp = app.test_client().post(
        f"/approvals/{eid}/approve",
        json={"reason": "ok", "reviewer": "someone-else"},
        headers=headers(),
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"
    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["status"] == "pending"


def test_resolution_records_the_authenticated_principal(tmp_path: Path):
    """The reviewer IS the authenticated principal, unconditionally.

    ``identity_source`` is the column authorization actually checks: only
    ``api_authenticated`` may later authorize an execution.
    """
    app = make_app()
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    resp = app.test_client().post(
        f"/approvals/{eid}/approve", json={"reason": "checked"}, headers=headers()
    )
    assert resp.status_code == 200

    conn = app.config["VOSCUS_DB_SERVICE"].connection
    row = conn.execute(
        "SELECT reviewer, identity_source FROM escalations WHERE escalation_id = ?",
        (eid,),
    ).fetchone()
    assert row["identity_source"] == "api_authenticated"
    assert row["reviewer"] == "operator-alice"


def test_legacy_shared_admin_is_explicitly_not_individual_provenance(tmp_path: Path):
    from tests.approvals_support import make_config  # noqa: PLC0415

    config = make_config()
    config.VOSCUS_OPERATOR_KEYS = {}
    app = create_app(config)
    eid = seed(app.config["VOSCUS_DB_SERVICE"], tmp_path)
    response = app.test_client().post(
        f"/approvals/{eid}/approve", json={"reason": "legacy"}, headers=headers(),
    )
    assert response.status_code == 200
    row = app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT reviewer, identity_source FROM escalations WHERE escalation_id = ?",
        (eid,),
    ).fetchone()
    assert row["reviewer"] == "shared:legacy-admin"
    assert row["identity_source"] == "api_shared_credential"


# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------


def test_detail_never_leaks_write_content(tmp_path: Path):
    """A file-write escalation carries secret-ish content in payload.requested; the
    detail response must never surface it."""
    from tests.agent_runtime_support import fs_connector  # local import: reuse helper
    from tests.guarded_files_support import ScriptedGitRunner

    (tmp_path / "a.txt").write_text("v1")
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    connector = fs_connector(tmp_path, runner=runner)
    marker = "AKIAIOSFODNN7EXAMPLE"
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt",
        content=f"AWS_KEY={marker}", overwrite=True,
    )
    action, evaluation = connector.build_and_evaluate(connector.assess(req, ACTOR))
    app = make_app()
    _a, _d, eid = app.config["VOSCUS_DB_SERVICE"].persist_evaluation(action, evaluation, "rq")
    raw = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_data(as_text=True)
    assert marker not in raw
    assert "AWS_KEY" not in raw
    assert ADMIN_KEY not in raw


# ---------------------------------------------------------------------------
# Execution resumes only after approval (real blocked runtime, file-backed DB)
# ---------------------------------------------------------------------------


def _run_agent(db_path: str, fs_config, request, holder: dict) -> threading.Thread:
    def _target() -> None:
        conn = connect_db(db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            runtime = AgentRuntime(
                DatabaseService(conn), ExecutionService(conn),
                approval_timeout=15, approval_poll_interval=0.1,
                retry_policy=retry_policy_from_config(),
            )
            holder["result"] = runtime.execute(
                FilesystemRuntimeConnector(fs_config), request,
                RuntimeContext(actor=ACTOR), operation_key="approval-route-operation",
            )
        except Exception as exc:  # pylint: disable=broad-except
            holder["error"] = exc
        finally:
            conn.close()

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    return thread


def _await_pending(client, holder: dict) -> str:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if holder.get("error") is not None:
            raise RuntimeError(holder["error"])
        approvals = client.get("/approvals", headers=headers()).get_json()["approvals"]
        if approvals:
            return approvals[0]["approval_id"]
        time.sleep(0.05)
    raise TimeoutError("no pending approval")


def _file_app(tmp_path: Path):
    db_path = str(tmp_path / "voscus.db")
    app = make_app(db_path=db_path)
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    ws = tmp_path / "ws"
    (ws / "target").mkdir(parents=True)
    (ws / "target" / "f.txt").write_text("x")
    fs_config = GuardedFilesystemConfig.for_workspace(
        str(ws), policy_path=Path("policies/filesystem.yaml")
    )
    request = FilesystemActionRequest(
        operation=FilesystemOperation.DELETE, path="target", recursive=True
    )
    return app, db_path, fs_config, request, ws


def test_execution_resumes_after_approve(tmp_path: Path):
    app, db_path, fs_config, request, ws = _file_app(tmp_path)
    client = app.test_client()
    holder: dict = {}
    thread = _run_agent(db_path, fs_config, request, holder)
    try:
        eid = _await_pending(client, holder)
        assert client.post(
            f"/approvals/{eid}/approve", json={}, headers=headers()
        ).status_code == 200
        thread.join(timeout=15)
        assert holder.get("result") is not None
        assert holder["result"].execution_status.value == "succeeded"
        assert not (ws / "target").exists()  # the delete executed
    finally:
        app.config["VOSCUS_DB_SERVICE"].close()


def test_execution_never_runs_after_reject(tmp_path: Path):
    app, db_path, fs_config, request, ws = _file_app(tmp_path)
    client = app.test_client()
    holder: dict = {}
    thread = _run_agent(db_path, fs_config, request, holder)
    try:
        eid = _await_pending(client, holder)
        assert client.post(
            f"/approvals/{eid}/reject", json={}, headers=headers()
        ).status_code == 200
        thread.join(timeout=15)
        assert isinstance(holder.get("error"), ExecutionRejectedError)
        assert (ws / "target").exists()  # the delete never executed
    finally:
        app.config["VOSCUS_DB_SERVICE"].close()
