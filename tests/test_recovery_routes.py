"""Authenticated, ownership-scoped recovery API regressions."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from types import SimpleNamespace
from uuid import uuid4

import pytest

from tests.factories import make_action, make_policy_set
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.lifecycle_service import SessionRunLifecycleService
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
from tests.hierarchy_support import legacy_hierarchy_writes
from tests.project_provisioning import provision_project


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
    # A real Session and Run: Phase 2 permits no partial linkage, and this test
    # needs the action to carry a canonical project to contrast with the
    # gateway's scope string.
    conn = db.connection
    provision_project(conn, project_key="canonical-lifecycle", agent_ids=("agent-1",))
    lifecycle = SessionRunLifecycleService(conn)
    with conn:
        session, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="canonical-lifecycle",
            agent_name="agent", metadata={}, operation_key="external-scope-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id="agent-1", project_scope="canonical-lifecycle",
            objective="external scope", metadata={},
            operation_key="external-scope-run",
        )
    project = SimpleNamespace(project_id=session.project_id)
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(
        action, evaluation, request_id="seed-external-scope"
    )
    with conn:
        domain_store.link_action_hierarchy(
            conn, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        domain_store.link_decision_hierarchy(
            conn, decision_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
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


# ---------------------------------------------------------------------------
# Scoped, lifecycle-linked unified work on the operator path
# ---------------------------------------------------------------------------
#
# ``_candidate`` compared the operation ledger's project SCOPE string with
# ``executions.project_id``, a canonical lifecycle project UUID. Because the list
# route never calls ``_candidate``, scoped unified UNKNOWN work was visible to an
# operator but could not be inspected or resolved — unresolvable through the API
# in any scoped deployment. Selection now goes through the ``api_project_scopes``
# bridge, exactly as ``GitHubAutomaticRecovery.due_candidates`` does.


def _seed_scoped_lifecycle(app, *, agent_id="agent-1", scope="scoped-project", key):
    """A scoped, lifecycle-linked unified UNKNOWN row.

    Session, run and the scope-to-UUID bridge row are all written by
    ``SessionRunLifecycleService`` — the production writer — so the two
    namespaces relate exactly as they do on a real request rather than by an
    assertion made here.
    """
    db = app.config["VOSCUS_DB_SERVICE"]
    executions = app.config["VOSCUS_EXECUTION_SERVICE"]
    conn = db.connection
    # Phase 2 requires the Project to exist before the agent presents its key.
    provision_project(conn, project_key=scope, agent_ids=(agent_id,))
    lifecycle = SessionRunLifecycleService(conn)
    with conn:
        session, _ = lifecycle.start_session(
            agent_id=agent_id, project_scope=scope, agent_name="agent",
            metadata={}, operation_key=f"{key}-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id=agent_id, project_scope=scope,
            objective="recovery", metadata={}, operation_key=f"{key}-run",
        )
    action = make_action(id=uuid4(), agent_id=agent_id)
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(
        action, evaluation, request_id=f"seed-{key}"
    )
    with conn:
        domain_store.link_action_hierarchy(
            conn, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        domain_store.link_decision_hierarchy(
            conn, decision_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    execution = executions.create_execution(
        action_id=action_id, decision_id=decision_id,
        project_id=session.project_id, session_id=session.session_id,
        run_id=run.run_id, executor_type="test", executor_id="worker",
        request_id=f"exec-{key}", idempotency_key=key, actor=agent_id,
    )
    executions.authorize_execution(execution.execution_id, actor=agent_id)
    executions.start_execution(execution.execution_id, actor=agent_id)
    executions.mark_execution_unknown(execution.execution_id, actor=agent_id)
    with conn:
        row = claim(
            conn, principal_id=agent_id, project_id=scope,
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
    return SimpleNamespace(
        row=row, scope=scope, project_id=session.project_id,
        session_id=session.session_id, run_id=run.run_id,
        action_id=action_id, execution_id=execution.execution_id,
    )


def _resolve_payload():
    """A well-formed operator resolution, so a 404 can only mean selection."""
    return {
        "outcome": "succeeded",
        "reason": "reviewed provider state",
        "evidence": {
            "source": "test-provider",
            "reference": "request/verified",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "digest": hashlib.sha256(b"scoped-state").hexdigest(),
            "attribution": "final_state_only",
        },
    }


def test_scoped_unified_unknown_can_be_inspected_and_resolved():
    """The Gate 3.4 repair: scoped unified work is no longer list-only."""
    app = create_app(RecoveryConfig)
    seeded = _seed_scoped_lifecycle(app, key="scoped-unified-key")
    # The premise: the two namespaces really are different values.
    assert seeded.row.project_id == "scoped-project"
    assert seeded.project_id != "scoped-project"
    client = app.test_client()
    headers = _headers(project="scoped-project")
    reference = recovery_reference(seeded.row)

    listed = client.get("/recovery/operations", headers=headers)
    assert listed.status_code == 200
    assert [item["operation_ref"] for item in listed.get_json()["operations"]] == [
        reference
    ]

    inspected = client.get(f"/recovery/operations/{reference}", headers=headers)
    assert inspected.status_code == 200, inspected.get_json()
    assert inspected.get_json()["execution_id"] == seeded.execution_id

    resolved = client.post(
        f"/recovery/operations/{reference}/resolve",
        headers=headers, json=_resolve_payload(),
    )
    assert resolved.status_code == 200, resolved.get_json()
    assert resolved.get_json()["execution_status"] == "succeeded"
    execution = app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (seeded.execution_id,),
    ).fetchone()
    assert execution[0] == "succeeded"


def _break_action_project(conn, seeded, other_project):
    conn.execute(
        "UPDATE actions SET project_id = ? WHERE action_id = ?",
        (other_project, seeded.action_id),
    )


def _break_action_session(conn, seeded, _other_project):
    conn.execute(
        "UPDATE actions SET session_id = NULL WHERE action_id = ?",
        (seeded.action_id,),
    )


def _break_action_run(conn, seeded, _other_project):
    conn.execute(
        "UPDATE actions SET run_id = NULL WHERE action_id = ?", (seeded.action_id,),
    )


def _break_cross_project(conn, seeded, other_project):
    for table, column, value in (
        ("executions", "execution_id", seeded.execution_id),
        ("actions", "action_id", seeded.action_id),
        ("sessions", "session_id", seeded.session_id),
        ("runs", "run_id", seeded.run_id),
    ):
        conn.execute(
            f"UPDATE {table} SET project_id = ? WHERE {column} = ?",
            (other_project, value),
        )


def _break_project_null_with_lifecycle(conn, seeded, _other_project):
    """Both project columns NULL while session and run are set.

    A ``NULL == NULL`` shortcut in the invariant would admit this.
    """
    conn.execute(
        "UPDATE executions SET project_id = NULL WHERE execution_id = ?",
        (seeded.execution_id,),
    )
    conn.execute(
        "UPDATE actions SET project_id = NULL WHERE action_id = ?", (seeded.action_id,),
    )


def _break_session_owner(conn, seeded, _other_project):
    conn.execute(
        "UPDATE sessions SET owner_agent_id = 'agent-2' WHERE session_id = ?",
        (seeded.session_id,),
    )


def _break_session_scope(conn, seeded, _other_project):
    conn.execute(
        "UPDATE sessions SET project_scope = 'elsewhere' WHERE session_id = ?",
        (seeded.session_id,),
    )


def _break_execution_session(conn, seeded, _other_project):
    """The mirror of ``_break_action_session``: the other side is NULL."""
    conn.execute(
        "UPDATE executions SET session_id = NULL WHERE execution_id = ?",
        (seeded.execution_id,),
    )


def _break_run_project(conn, seeded, other_project):
    conn.execute(
        "UPDATE runs SET project_id = ? WHERE run_id = ?",
        (other_project, seeded.run_id),
    )


def _break_run_owner(conn, seeded, _other_project):
    conn.execute(
        "UPDATE runs SET owner_agent_id = 'agent-2' WHERE run_id = ?",
        (seeded.run_id,),
    )


def _break_bridge(conn, seeded, _other_project):
    """Remove the only sanctioned crossing between the two namespaces."""
    conn.execute(
        "DELETE FROM api_project_scopes WHERE project_scope = ?", (seeded.scope,),
    )


_OPERATOR_NEGATIVES = {
    "action project differs": _break_action_project,
    "action has no session": _break_action_session,
    "action has no run": _break_action_run,
    "lifecycle is in another project": _break_cross_project,
    "project null while session and run are set": _break_project_null_with_lifecycle,
    "session owned by another principal": _break_session_owner,
    "session opened under another scope": _break_session_scope,
    "execution has no session while the action does": _break_execution_session,
    "run project differs": _break_run_project,
    "run owned by another principal": _break_run_owner,
    "scope is not bridged to any project": _break_bridge,
}


@pytest.mark.parametrize("description", sorted(_OPERATOR_NEGATIVES))
def test_one_broken_link_hides_the_scoped_row_from_inspect_and_resolve(description):
    """Same expected-outcome table as the automatic path, its own ledger.

    ``due_candidates`` reads ``github_gateway_requests`` and ``_candidate`` reads
    the unified operation ledger, so the row cannot be shared — only the shapes
    and their expected verdicts are. Each case changes exactly one thing about an
    otherwise eligible row.
    """
    app = create_app(RecoveryConfig)
    seeded = _seed_scoped_lifecycle(app, key="scoped-negative-key")
    other = Project(name="another-lifecycle-project")
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    with conn:
        domain_store.insert_project(conn, other)
        # Migration 033 makes most of these shapes unwritable. The point of this
        # test is unchanged and still worth proving: IF such a row exists — from
        # a pre-033 database or out-of-band damage — the operator read path must
        # refuse it. The write guard and the read guard are independent
        # defenses, so the read one keeps its own coverage.
        with legacy_hierarchy_writes(conn):
            _OPERATOR_NEGATIVES[description](conn, seeded, other.project_id)

    headers = _headers(project=seeded.scope)
    reference = recovery_reference(seeded.row)
    client = app.test_client()
    assert client.get(
        f"/recovery/operations/{reference}", headers=headers
    ).status_code == 404, description
    assert client.post(
        f"/recovery/operations/{reference}/resolve", headers=headers,
        json=_resolve_payload(),
    ).status_code == 404, description
    execution = conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (seeded.execution_id,),
    ).fetchone()
    assert execution[0] == "unknown", description


def test_scoped_unified_recovery_is_still_cross_principal_isolated():
    """Bridging the namespaces must not widen who may act on a row."""
    app = create_app(RecoveryConfig)
    seeded = _seed_scoped_lifecycle(app, key="scoped-isolation-key")
    reference = recovery_reference(seeded.row)
    client = app.test_client()
    # Right scope, wrong agent credential.
    assert client.get(
        f"/recovery/operations/{reference}",
        headers=_headers(agent_key="agent-two-key", project=seeded.scope),
    ).status_code == 404
    # Right agent, wrong scope.
    assert client.get(
        f"/recovery/operations/{reference}",
        headers=_headers(project="some-other-scope"),
    ).status_code == 404


def test_legacy_uuid_valued_scope_remains_operator_recoverable():
    """Pre-024 rows lose *automatic* eligibility, not operator recovery.

    ``024_github_gateway_scope.sql`` backfilled the gateway scope column from the
    UUID namespace, so a migrated database can hold rows whose scope is a
    lifecycle UUID. ``due_candidates`` now excludes them — no bridge row is ever
    keyed by a UUID — which is only acceptable because an operator can still
    reach them by supplying that UUID as the project scope. That claim is proved
    here rather than asserted in a report.
    """
    app = create_app(RecoveryConfig)
    db = app.config["VOSCUS_DB_SERVICE"]
    executions = app.config["VOSCUS_EXECUTION_SERVICE"]
    # Fully linked, because Phase 2 has no partial shape. What makes this row
    # "legacy" is the gateway scope being a UUID (below), not the action's
    # linkage, so the test's subject is untouched.
    conn = db.connection
    provision_project(conn, project_key="pre-024-lifecycle", agent_ids=("agent-1",))
    lifecycle = SessionRunLifecycleService(conn)
    with conn:
        session, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="pre-024-lifecycle",
            agent_name="agent", metadata={}, operation_key="legacy-scope-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id="agent-1", project_scope="pre-024-lifecycle",
            objective="legacy scope", metadata={}, operation_key="legacy-scope-run",
        )
    project = SimpleNamespace(project_id=session.project_id)
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(
        action, evaluation, request_id="seed-legacy-scope"
    )
    with conn:
        domain_store.link_action_hierarchy(
            conn, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        domain_store.link_decision_hierarchy(
            conn, decision_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    execution = executions.create_execution(
        action_id=action_id, decision_id=decision_id,
        project_id=project.project_id, executor_type="github_gateway",
        executor_id="dead-gateway", request_id="exec-legacy-scope",
        idempotency_key="legacy-scope-key", actor="agent-1",
    )
    executions.authorize_execution(execution.execution_id, actor="agent-1")
    executions.start_execution(execution.execution_id, actor="agent-1")
    executions.mark_execution_unknown(execution.execution_id, actor="agent-1")
    row = _seed_github_row(
        app, project_id=project.project_id, key="legacy-scope-key",
        linked_row=SimpleNamespace(
            action_id=action_id, decision_id=decision_id,
            execution_id=execution.execution_id,
        ),
    )

    headers = _headers(project=project.project_id)
    client = app.test_client()
    listed = client.get("/recovery/operations", headers=headers)
    assert listed.status_code == 200
    reference = github_ledger.recovery_reference(row)
    assert [item["operation_ref"] for item in listed.get_json()["operations"]] == [
        reference
    ]
    inspected = client.get(f"/recovery/operations/{reference}", headers=headers)
    assert inspected.status_code == 200, inspected.get_json()
    assert inspected.get_json()["execution_id"] == execution.execution_id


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
                "attribution": "final_state_only",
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
                "attribution": "final_state_only",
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
        "attribution": "final_state_only",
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
                "attribution": "final_state_only",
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
                "attribution": "final_state_only",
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
                "attribution": "final_state_only",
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
                "attribution": "final_state_only",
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


# ---------------------------------------------------------------------------
# Query cost (Chunk C)
# ---------------------------------------------------------------------------

def test_the_recovery_listing_scans_each_ledger_once(tmp_path):
    """The re-scan is gone: one ledger listing per ledger, not one per row.

    The list path used to filter results through `_candidate`, which turns an
    opaque reference back into a row by re-running
    `list_recovery_candidates(limit=1000)` and scanning it linearly -- so every
    returned row triggered a full ledger scan to rediscover itself. A 100-row
    page cost ~100 full scans.

    **The narrower claim is deliberate.** This asserts the ledger scan is
    constant, not that the whole endpoint is. Per-row link validation (action,
    execution, and the session/run agreement it cascades into) still costs a few
    indexed point lookups per result. Batching those means restructuring four
    validators on a Phase 1 surface, which is out of this chunk's scope and is
    recorded as an outstanding item rather than claimed.
    """
    from tests.query_count_support import count_queries  # noqa: PLC0415

    app = create_app(RecoveryConfig)
    for index in range(6):
        _seed_unknown(app, key=f"cost-key-{index}")
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    client = app.test_client()

    def _ledger_scans(limit):
        _response, log = count_queries(
            conn,
            lambda: client.get(f"/recovery/operations?limit={limit}", headers=_headers()),
        )
        return len([sql for sql in log if "FROM operation_ledger" in sql])

    one, many = _ledger_scans(1), _ledger_scans(6)

    assert one == many, (
        f"the ledger was scanned {one} time(s) for one row and {many} for six; "
        "the per-row re-resolution is back"
    )


def test_the_recovery_listing_still_returns_the_same_rows(tmp_path):
    """Cheaper must not mean different: the visibility predicate is unchanged."""
    app = create_app(RecoveryConfig)
    for index in range(3):
        _seed_unknown(app, key=f"same-key-{index}")

    payload = app.test_client().get(
        "/recovery/operations?limit=100", headers=_headers(),
    ).get_json()

    assert len(payload["operations"]) == 3


def test_the_recovery_listing_still_hides_another_agents_rows(tmp_path):
    """The ownership predicate survived the split."""
    app = create_app(RecoveryConfig)
    _seed_unknown(app, agent_id="agent-1", key="mine-key")
    _seed_unknown(app, agent_id="agent-2", key="theirs-key")

    payload = app.test_client().get(
        "/recovery/operations?limit=100", headers=_headers(agent_key="agent-one-key"),
    ).get_json()

    assert len(payload["operations"]) == 1
