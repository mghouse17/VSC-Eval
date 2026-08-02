"""Authenticated, ownership-scoped recovery API regressions."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from types import SimpleNamespace
from uuid import uuid4

from tests.factories import make_action, make_policy_set
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.operation_ledger import (
    LedgerStatus,
    claim,
    recovery_reference,
    transition,
)
from voscus.engine.orchestrator import evaluate_action
from voscus.domain_model.project import Project
from voscus.github_gateway import idempotency as github_ledger
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.recovery import GitHubEvidenceVerifier
from tests.github_gateway_support import FakeTransport, make_config


class RecoveryConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_OPERATOR_KEYS = {"operator-key": "operator-alice"}
    VOSCUS_ADMIN_KEY = "legacy-key"
    VOSCUS_AGENT_KEYS = {"agent-one-key": "agent-1", "agent-two-key": "agent-2"}
    VOSCUS_RECOVERY_EVIDENCE_VERIFIER = staticmethod(
        lambda *, evidence, context: "test-trusted-verifier"
    )


def _headers(*, agent_key="agent-one-key", operator_key="operator-key", project=None):
    headers = {
        "Authorization": f"Bearer {agent_key}",
        "X-Voscus-Admin-Key": operator_key,
    }
    if project is not None:
        headers["X-Voscus-Project-ID"] = project
    return headers


def _seed_unknown(app, *, agent_id="agent-1", key="unknown-key"):
    db = app.config["VOSCUS_DB_SERVICE"]
    executions = app.config["VOSCUS_EXECUTION_SERVICE"]
    action = make_action(id=uuid4(), agent_id=agent_id)
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _approval_id = db.persist_evaluation(
        action, evaluation, request_id=f"seed-{key}"
    )
    execution = executions.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="test", executor_id="worker", request_id=f"exec-{key}",
        idempotency_key=key, actor=agent_id,
    )
    executions.authorize_execution(execution.execution_id, actor=agent_id)
    executions.start_execution(execution.execution_id, actor=agent_id)
    executions.mark_execution_unknown(execution.execution_id, actor=agent_id)
    conn = db.connection
    with conn:
        row = claim(
            conn, principal_id=agent_id, project_id=None,
            operation="agent_runtime:test", idempotency_key=key,
            request_fingerprint=f"fingerprint-{key}", actor_id=agent_id,
            lease_owner="dead-worker",
        ).row
        row = transition(
            conn, row, to_status=LedgerStatus.EVALUATED,
            expected_fencing_token=row.fencing_token,
            action_id=action_id, decision_id=decision_id, policy_outcome="ALLOW",
        )
        row = transition(
            conn, row, to_status=LedgerStatus.EXECUTION_CLAIMED,
            expected_fencing_token=row.fencing_token,
            execution_id=execution.execution_id,
        )
        row = transition(
            conn, row, to_status=LedgerStatus.UNKNOWN,
            expected_fencing_token=row.fencing_token,
            external_state_evidence={"source": "test-provider", "request_id": "safe"},
        )
    return row


def _seed_authorized_execution(app, *, key="authorized-key"):
    db = app.config["VOSCUS_DB_SERVICE"]
    executions = app.config["VOSCUS_EXECUTION_SERVICE"]
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(
        action, evaluation, request_id=f"seed-{key}"
    )
    execution = executions.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="github_gateway", executor_id="dead-gateway",
        request_id=f"exec-{key}", idempotency_key=key, actor="agent-1",
    )
    executions.authorize_execution(execution.execution_id, actor="agent-1")
    return SimpleNamespace(
        action_id=action_id, decision_id=decision_id,
        execution_id=execution.execution_id,
    )


def _seed_stuck(app, *, key="stuck-key"):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    with conn:
        row = claim(
            conn, principal_id="agent-1", project_id=None,
            operation="agent_runtime:test", idempotency_key=key,
            request_fingerprint=f"fingerprint-{key}", actor_id="agent-1",
            lease_owner="dead-worker", lease_seconds=-1,
        ).row
        row = transition(
            conn, row, to_status=LedgerStatus.EVALUATED,
            expected_fencing_token=row.fencing_token, policy_outcome="ALLOW",
        )
        return transition(
            conn, row, to_status=LedgerStatus.EXECUTION_CLAIMED,
            expected_fencing_token=row.fencing_token,
        )


def _seed_project_unknown(app, project_id, *, key):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    with conn:
        row = claim(
            conn, principal_id="agent-1", project_id=project_id,
            operation="agent_runtime:test", idempotency_key=key,
            request_fingerprint=f"fingerprint-{key}", actor_id="agent-1",
            lease_owner="dead-worker", lease_seconds=-1,
        ).row
        row = transition(
            conn, row, to_status=LedgerStatus.EVALUATED,
            expected_fencing_token=row.fencing_token, policy_outcome="ALLOW",
        )
        row = transition(
            conn, row, to_status=LedgerStatus.EXECUTION_CLAIMED,
            expected_fencing_token=row.fencing_token,
        )
        return transition(
            conn, row, to_status=LedgerStatus.UNKNOWN,
            expected_fencing_token=row.fencing_token,
        )


def _seed_github_row(
    app, *, agent_id="agent-1", project_id="__default__", key="github-key",
    status="unknown", linked_row=None, desired_state=None,
    operation="create_pull_request", correlation_id=None,
):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    identity = github_ledger.LedgerIdentity(agent_id, project_id, key)
    claimed = github_ledger.claim(
        conn, identity=identity, request_fingerprint=f"github-fp-{key}",
        operation=operation, repository="octocat/hello-world",
        lease_owner="dead-gateway", lease_seconds=-1,
    )
    fields = {"status": status}
    if linked_row is not None:
        fields.update({
            "action_id": linked_row.action_id,
            "decision_id": linked_row.decision_id,
            "execution_id": linked_row.execution_id,
        })
    if desired_state is not None:
        fields["external_state_evidence_json"] = json.dumps(
            desired_state, sort_keys=True, separators=(",", ":")
        )
    if correlation_id is not None:
        fields["external_correlation_id"] = correlation_id
    github_ledger.update(
        conn, identity, expected_fencing_token=claimed.row.fencing_token,
        **fields,
    )
    row = github_ledger.load(conn, identity)
    assert row is not None
    return row


def test_recovery_requires_both_named_operator_and_owner_credentials():
    app = create_app(RecoveryConfig)
    client = app.test_client()
    assert client.get("/recovery/operations").status_code == 401
    assert client.get(
        "/recovery/operations",
        headers={"X-Voscus-Admin-Key": "operator-key"},
    ).status_code == 401
    shared = client.get(
        "/recovery/operations", headers=_headers(operator_key="legacy-key")
    )
    assert shared.status_code == 403
    assert shared.get_json()["error"]["code"] == "individual_operator_required"


def test_list_and_inspect_are_principal_scoped_and_hide_operation_key():
    app = create_app(RecoveryConfig)
    own = _seed_unknown(app, key="owner-secret-key")
    other = _seed_unknown(app, agent_id="agent-2", key="other-key")
    client = app.test_client()
    response = client.get("/recovery/operations", headers=_headers())
    assert response.status_code == 200
    operations = response.get_json()["operations"]
    assert [item["operation_ref"] for item in operations] == [recovery_reference(own)]
    assert "owner-secret-key" not in response.get_data(as_text=True)
    hidden = client.get(
        f"/recovery/operations/{recovery_reference(other)}", headers=_headers()
    )
    assert hidden.status_code == 404
    events = app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT event_type, actor_id FROM audit_log "
        "WHERE event_type IN ('recovery_operations_listed',"
        "'recovery_operation_inspected') ORDER BY rowid"
    ).fetchall()
    # The successful list is audited. The cross-principal 404 discloses nothing
    # and therefore does not manufacture an inspection event.
    assert [tuple(event) for event in events] == [
        ("recovery_operations_listed", "operator-alice")
    ]


def test_successful_inspection_is_audited():
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app)
    response = app.test_client().get(
        f"/recovery/operations/{recovery_reference(row)}", headers=_headers()
    )
    assert response.status_code == 200
    event = app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT actor_id, execution_id FROM audit_log "
        "WHERE event_type='recovery_operation_inspected'"
    ).fetchone()
    assert tuple(event) == ("operator-alice", row.execution_id)


def test_list_fails_closed_when_access_audit_cannot_commit(monkeypatch):
    app = create_app(RecoveryConfig)
    _seed_unknown(app)

    def fail_audit(*_args, **_kwargs):
        raise sqlite3.OperationalError("injected")

    monkeypatch.setattr("voscus.routes.recovery.append_audit_event", fail_audit)
    response = app.test_client().get("/recovery/operations", headers=_headers())
    assert response.status_code == 500
    assert response.get_json()["error"]["code"] == "audit_failed"


def test_list_and_inspect_deny_cross_project_access():
    app = create_app(RecoveryConfig)
    project_a = _seed_project_unknown(app, "project-a", key="project-a-key")
    project_b = _seed_project_unknown(app, "project-b", key="project-b-key")
    client = app.test_client()
    listed = client.get(
        "/recovery/operations", headers=_headers(project="project-a")
    ).get_json()["operations"]
    assert [item["operation_ref"] for item in listed] == [
        recovery_reference(project_a)
    ]
    denied = client.get(
        f"/recovery/operations/{recovery_reference(project_b)}",
        headers=_headers(project="project-a"),
    )
    assert denied.status_code == 404


def test_github_recovery_is_principal_and_project_scoped_and_hides_raw_key():
    app = create_app(RecoveryConfig)
    own = _seed_github_row(app, key="github-secret-key")
    _seed_github_row(app, agent_id="agent-2", key="other-agent-key")
    other_project = _seed_github_row(
        app, project_id="project-b", key="other-project-key"
    )
    client = app.test_client()
    response = client.get("/recovery/operations", headers=_headers())
    assert response.status_code == 200
    refs = [item["operation_ref"] for item in response.get_json()["operations"]]
    assert github_ledger.recovery_reference(own) in refs
    assert "github-secret-key" not in response.get_data(as_text=True)
    denied = client.get(
        f"/recovery/operations/{github_ledger.recovery_reference(other_project)}",
        headers=_headers(),
    )
    assert denied.status_code == 404


def test_github_external_scope_is_distinct_from_canonical_execution_project():
    app = create_app(RecoveryConfig)
    db = app.config["VOSCUS_DB_SERVICE"]
    executions = app.config["VOSCUS_EXECUTION_SERVICE"]
    project = Project(name="canonical-lifecycle-project")
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(
        action, evaluation, request_id="seed-external-scope"
    )
    with db.connection:
        domain_store.insert_project(db.connection, project)
        domain_store.link_action_hierarchy(
            db.connection, action_id, project_id=project.project_id,
            session_id=None, run_id=None,
        )
        domain_store.link_decision_hierarchy(
            db.connection, decision_id, project_id=project.project_id,
            session_id=None, run_id=None,
        )
    execution = executions.create_execution(
        action_id=action_id, decision_id=decision_id,
        project_id=project.project_id, executor_type="github_gateway",
        executor_id="dead-gateway", request_id="exec-external-scope",
        idempotency_key="external-scope-key", actor="agent-1",
    )
    executions.authorize_execution(execution.execution_id, actor="agent-1")
    executions.start_execution(execution.execution_id, actor="agent-1")
    executions.mark_execution_unknown(execution.execution_id, actor="agent-1")
    linked = SimpleNamespace(
        action_id=action_id, decision_id=decision_id,
        execution_id=execution.execution_id,
    )
    row = _seed_github_row(
        app, project_id="owner/repository", key="external-scope-key",
        linked_row=linked,
    )

    response = app.test_client().get(
        "/recovery/operations", headers=_headers(project="owner/repository")
    )

    assert response.status_code == 200
    refs = [item["operation_ref"] for item in response.get_json()["operations"]]
    assert refs == [github_ledger.recovery_reference(row)]


def test_reconcile_expired_github_post_dispatch_quarantines_without_dispatch():
    app = create_app(RecoveryConfig)
    row = _seed_github_row(app, status="executing")
    response = app.test_client().post(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/reconcile",
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "unknown"
    persisted = github_ledger.load(
        app.config["VOSCUS_DB_SERVICE"].connection, row.identity
    )
    assert persisted is not None and persisted.status == "unknown"
    assert persisted.external_state_evidence == {
        "reason": "expired_post_dispatch_owner"
    }


def test_reconcile_github_crash_before_execution_start_abandons_safely():
    app = create_app(RecoveryConfig)
    links = _seed_authorized_execution(app)
    row = _seed_github_row(
        app, status="executing", key="pre-start-crash", linked_row=links
    )
    response = app.test_client().post(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/reconcile",
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "abandoned"
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (links.execution_id,),
    ).fetchone()[0] == "cancelled"


def test_resolve_linked_github_unknown_updates_execution_and_gateway_atomically():
    app = create_app(RecoveryConfig)
    execution_row = _seed_unknown(app, key="linked-execution")
    row = _seed_github_row(
        app, key="linked-github", linked_row=execution_row
    )
    reason_marker = "GITHUB_RAW_OPERATOR_REASON_MUST_NOT_PERSIST"
    response = app.test_client().post(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/resolve",
        json={
            "outcome": "failed", "reason": reason_marker,
            "evidence": {
                "source": "github-read-api", "reference": "request/123",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "digest": hashlib.sha256(b"github-state").hexdigest(),
            },
        },
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "failed"
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (execution_row.execution_id,),
    ).fetchone()[0] == "failed"
    assert github_ledger.load(conn, row.identity).status == "failed"
    blob = " ".join(
        str(value) for table in ("github_gateway_requests", "audit_log")
        for record in conn.execute(f"SELECT * FROM {table}")
        for value in tuple(record) if value is not None
    )
    assert reason_marker not in blob


def test_github_resolution_rolls_back_execution_if_gateway_finalization_fails(
    monkeypatch,
):
    app = create_app(RecoveryConfig)
    execution_row = _seed_unknown(app, key="rollback-execution")
    row = _seed_github_row(
        app, key="rollback-github", linked_row=execution_row
    )
    original_update = github_ledger.update

    def fail_terminal(connection, identity, *, expected_fencing_token, **fields):
        if fields.get("status") == "succeeded":
            raise RuntimeError("injected github finalization failure")
        return original_update(
            connection, identity,
            expected_fencing_token=expected_fencing_token, **fields,
        )

    monkeypatch.setattr(github_ledger, "update", fail_terminal)
    response = app.test_client().post(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/resolve",
        json={
            "outcome": "succeeded", "reason": "reviewed provider state",
            "evidence": {
                "source": "github-read-api", "reference": "request/rollback",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "digest": hashlib.sha256(b"github-state").hexdigest(),
            },
        },
        headers=_headers(),
    )
    assert response.status_code == 409
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (execution_row.execution_id,),
    ).fetchone()[0] == "unknown"
    assert github_ledger.load(conn, row.identity).status == "unknown"


def test_concrete_github_verifier_resolves_via_get_without_redispatch():
    app = create_app(RecoveryConfig)
    execution_row = _seed_unknown(app, key="verified-execution")
    desired = {"branch": "feature", "expected_sha": "abc"}
    row = _seed_github_row(
        app, key="verified-github", linked_row=execution_row,
        desired_state=desired, operation="delete_branch",
    )
    transport = FakeTransport()  # its default GET 404 proves branch absence
    config = make_config()
    verifier = GitHubEvidenceVerifier(
        GitHubClient(GitHubCredential.for_test(), transport, config), config,
    )
    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = verifier
    observed = app.test_client().get(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/evidence",
        headers=_headers(),
    )
    assert observed.status_code == 200
    observation = observed.get_json()
    assert observation["outcome"] == "succeeded"
    response = app.test_client().post(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/resolve",
        json={
            "outcome": "succeeded", "reason": "branch absence verified",
            "evidence": observation["evidence"],
        }, headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["execution_status"] == "succeeded"
    assert transport.calls
    assert {method for method, _url in transport.calls} == {"GET"}


def test_evidence_observation_requires_dual_auth_and_concrete_verifier():
    app = create_app(RecoveryConfig)
    execution_row = _seed_unknown(app, key="observe-auth-execution")
    row = _seed_github_row(
        app, key="observe-auth-github", linked_row=execution_row,
        desired_state={"branch": "feature", "expected_sha": "abc"},
        operation="delete_branch",
    )
    path = f"/recovery/operations/{github_ledger.recovery_reference(row)}/evidence"
    client = app.test_client()
    assert client.get(path).status_code == 401
    assert client.get(path, headers={
        "X-Voscus-Admin-Key": "operator-key",
    }).status_code == 401
    response = client.get(path, headers=_headers())
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == (
        "recovery_evidence_verifier_unavailable"
    )


def test_workflow_unknown_resolves_from_provider_returned_run_id():
    app = create_app(RecoveryConfig)
    execution_row = _seed_unknown(app, key="workflow-execution")
    desired = {"workflow_id": "deploy.yml", "ref": "main", "input_names": []}
    row = _seed_github_row(
        app, key="workflow-github", linked_row=execution_row,
        desired_state=desired, operation="trigger_workflow",
        correlation_id="workflow-run:42",
    )
    transport = FakeTransport().route(
        "GET", "/actions/runs/42", 200,
        {"id": 42, "workflow_id": 9, "event": "workflow_dispatch",
         "head_branch": "main", "path": ".github/workflows/deploy.yml@main"},
    )
    config = make_config()
    verifier = GitHubEvidenceVerifier(
        GitHubClient(GitHubCredential.for_test(), transport, config), config,
    )
    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = verifier
    observation = verifier.inspect({
        "ledger_source": "github", "repository": row.repository,
        "operation": f"github.{row.operation}", "proposed_outcome": "succeeded",
        "external_correlation_id": row.external_correlation_id,
        "desired_state": desired,
    })
    assert observation is not None
    response = app.test_client().post(
        f"/recovery/operations/{github_ledger.recovery_reference(row)}/resolve",
        json={"outcome": "succeeded", "reason": "run identity verified",
              "evidence": observation.descriptor()},
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["execution_status"] == "succeeded"
    assert [method for method, _url in transport.calls] == ["GET", "GET"]


def test_workflow_unknown_resolves_from_server_owned_dispatch_correlation():
    app = create_app(RecoveryConfig)
    execution_row = _seed_unknown(app, key="workflow-correlation-execution")
    correlation = "vc_" + "c" * 64
    desired = {
        "workflow_id": "deploy.yml", "ref": "main", "input_names": [],
        "workflow_correlation_id": correlation,
    }
    row = _seed_github_row(
        app, key="workflow-correlation-github", linked_row=execution_row,
        desired_state=desired, operation="trigger_workflow",
        correlation_id=f"workflow-correlation:{correlation}",
    )
    transport = FakeTransport().route(
        "GET", "/actions/workflows/deploy.yml/runs", 200,
        {"workflow_runs": [{
            "id": 43, "workflow_id": 9, "event": "workflow_dispatch",
            "head_branch": "main", "display_title": f"voscus:{correlation}",
            "path": ".github/workflows/deploy.yml@main",
        }]},
    )
    config = make_config()
    verifier = GitHubEvidenceVerifier(
        GitHubClient(GitHubCredential.for_test(), transport, config), config,
    )
    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = verifier
    path = f"/recovery/operations/{github_ledger.recovery_reference(row)}"

    observed = app.test_client().get(f"{path}/evidence", headers=_headers())
    assert observed.status_code == 200
    observation = observed.get_json()
    response = app.test_client().post(
        f"{path}/resolve",
        json={
            "outcome": "succeeded", "reason": "dispatch correlation verified",
            "evidence": observation["evidence"],
        },
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["execution_status"] == "succeeded"
    assert [method for method, _url in transport.calls] == ["GET", "GET"]


def test_agent_transition_surface_cannot_self_reconcile_unknown():
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app)
    response = app.test_client().patch(
        f"/executions/{row.execution_id}",
        json={"transition": "reconcile", "succeeded": True,
              "observed_effects": {"caller": "asserted"}},
        headers={"Authorization": "Bearer agent-one-key"},
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_reconcile_unknown_records_operator_attempt_without_resolving():
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app)
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/reconcile",
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "unknown"
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    audit = conn.execute(
        "SELECT actor_id FROM audit_log "
        "WHERE event_type='execution_reconciliation_attempted' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    assert audit[0] == "operator-alice"


def test_reconcile_expired_post_claim_owner_quarantines_without_dispatch():
    app = create_app(RecoveryConfig)
    row = _seed_stuck(app)
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/reconcile",
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "unknown"
    assert app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT COUNT(*) FROM executions"
    ).fetchone()[0] == 0


def test_resolve_updates_execution_and_ledger_atomically_with_bounded_evidence():
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app)
    reason_marker = "RAW_OPERATOR_REASON_MUST_NOT_PERSIST"
    evidence = {
        "source": "provider-read-api",
        "reference": "provider/request/123",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "digest": hashlib.sha256(b"provider-result").hexdigest(),
    }
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/resolve",
        json={"outcome": "succeeded", "reason": reason_marker, "evidence": evidence},
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "succeeded"
    assert response.get_json()["execution_status"] == "succeeded"
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    execution = conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()
    assert execution[0] == "succeeded"
    blob = " ".join(
        str(value) for table in ("operation_ledger", "audit_log")
        for record in conn.execute(f"SELECT * FROM {table}")
        for value in tuple(record) if value is not None
    )
    assert reason_marker not in blob
    resolved = conn.execute(
        "SELECT actor_id, execution_id FROM audit_log "
        "WHERE event_type='execution_reconciliation_resolved' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    assert tuple(resolved) == ("operator-alice", row.execution_id)


def test_resolve_rejects_unbounded_or_incomplete_evidence():
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app)
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/resolve",
        json={"outcome": "failed", "reason": "checked",
              "evidence": {"raw_provider_response": "secret"}},
        headers=_headers(),
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_resolve_fails_closed_without_trusted_evidence_verifier():
    app = create_app(RecoveryConfig)
    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = None
    row = _seed_unknown(app)
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/resolve",
        json={
            "outcome": "failed", "reason": "operator reviewed",
            "evidence": {
                "source": "provider-read-api", "reference": "request/123",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "digest": hashlib.sha256(b"provider-result").hexdigest(),
            },
        }, headers=_headers(),
    )
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == (
        "recovery_evidence_verifier_unavailable"
    )


def test_resolve_rejects_unverified_evidence_without_changing_state():
    app = create_app(RecoveryConfig)
    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = (
        lambda **_kwargs: None
    )
    row = _seed_unknown(app)
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/resolve",
        json={
            "outcome": "succeeded", "reason": "operator reviewed",
            "evidence": {
                "source": "provider-read-api", "reference": "request/123",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "digest": hashlib.sha256(b"provider-result").hexdigest(),
            },
        }, headers=_headers(),
    )
    assert response.status_code == 422
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "unknown"


def test_trusted_verifier_receives_only_bounded_safe_context():
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app, key="RAW_KEY_MUST_NOT_REACH_VERIFIER")
    captured = {}

    def verify(*, evidence, context):
        captured.update({"evidence": evidence, "context": context})
        return "provider-read-verifier-v1"

    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = verify
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/resolve",
        json={
            "outcome": "failed", "reason": "RAW_REASON_MUST_NOT_REACH_VERIFIER",
            "evidence": {
                "source": "provider-read-api", "reference": "request/123",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "digest": hashlib.sha256(b"provider-result").hexdigest(),
            },
        }, headers=_headers(),
    )
    assert response.status_code == 200
    verifier_blob = repr(captured)
    assert "RAW_KEY_MUST_NOT_REACH_VERIFIER" not in verifier_blob
    assert "RAW_REASON_MUST_NOT_REACH_VERIFIER" not in verifier_blob
    assert captured["context"]["principal_id"] == "agent-1"
    assert captured["context"]["proposed_outcome"] == "failed"


def test_resolve_rolls_back_execution_if_ledger_finalization_fails(monkeypatch):
    app = create_app(RecoveryConfig)
    row = _seed_unknown(app)

    def fail_transition(*_args, **_kwargs):
        raise ValueError("injected ledger failure")

    monkeypatch.setattr("voscus.routes.recovery.transition", fail_transition)
    response = app.test_client().post(
        f"/recovery/operations/{recovery_reference(row)}/resolve",
        json={
            "outcome": "succeeded",
            "reason": "provider state reviewed",
            "evidence": {
                "source": "provider-read-api",
                "reference": "provider/request/123",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "digest": hashlib.sha256(b"provider-result").hexdigest(),
            },
        },
        headers=_headers(),
    )
    assert response.status_code == 409
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "unknown"
    assert conn.execute(
        "SELECT status FROM operation_ledger WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "unknown"
