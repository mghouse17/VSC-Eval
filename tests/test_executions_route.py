"""Tests for the execution HTTP routes (create / transition / get)."""

from __future__ import annotations

import uuid

import pytest

from tests.factories import make_action, make_policy_set, make_rule
from voscus.app import create_app
from voscus.config import Config
from voscus.db.errors import ExecutionStaleStateError
from voscus.engine.orchestrator import evaluate_action

HEADERS = {"X-Voscus-API-Key": "test-key"}


class ExecTestConfig(Config):
    """Flask config for the execution-route tests (in-memory DB, test agent key)."""

    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _seed(app, *, escalate: bool = False, agent_id: str = "test-agent"):
    """Persist an ALLOW (or ESCALATE) action+decision; return (action_id, decision_id)."""
    db = app.config["VOSCUS_DB_SERVICE"]
    action = make_action(id=uuid.uuid4(), agent_id=agent_id)
    policy = (
        make_policy_set(require_approval=(make_rule(id="ra"),)) if escalate
        else make_policy_set()
    )
    result = evaluate_action(action=action, policy_set=policy)
    action_id, decision_id, _esc = db.persist_evaluation(
        action=action, evaluation=result, request_id="seed"
    )
    return action_id, decision_id


def _app():
    return create_app(ExecTestConfig)


def _create_body(decision_id, **over):
    body = {"executor_type": "claude_code", "executor_id": "tool-1", "decision_id": decision_id}
    body.update(over)
    return body


def _create(client, action_id, decision_id, *, headers=None, **over):
    if headers is None:
        headers = {**HEADERS, "Idempotency-Key": f"idem-{uuid.uuid4()}"}
    return client.post(
        f"/actions/{action_id}/executions", json=_create_body(decision_id, **over),
        headers=headers,
    )


def _patch(client, execution_id, transition, *, headers=None, **fields):
    body = {"transition": transition, **fields}
    return client.patch(
        f"/executions/{execution_id}", json=body, headers=HEADERS if headers is None else headers
    )


def _claim(client, execution_id, *, owner="worker-a"):
    response = client.post(
        f"/executions/{execution_id}/lease", json={"lease_owner": owner}, headers=HEADERS,
    )
    assert response.status_code == 200
    body = response.get_json()
    return {"lease_owner": body["lease_owner"], "fencing_token": body["fencing_token"]}


def _start(client, execution_id):
    lease = _claim(client, execution_id)
    return _patch(client, execution_id, "start", lease=lease), lease


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


def test_create_returns_201_with_canonical_body_and_location():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)

    resp = _create(client, action_id, decision_id)

    assert resp.status_code == 201
    body = resp.get_json()
    assert body["status"] == "pending"
    assert body["action_id"] == action_id
    assert body["decision_id"] == decision_id
    assert body["executor_type"] == "claude_code"
    assert body["attempt_number"] == 1
    assert body["request_id"]
    assert resp.headers["Location"] == f"/executions/{body['execution_id']}"


def test_create_echoes_request_id_header():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)

    resp = client.post(
        f"/actions/{action_id}/executions",
        json=_create_body(decision_id),
        headers={
            **HEADERS,
            "X-Request-ID": "req-abc-123",
            "Idempotency-Key": "idem-request-id",
        },
    )
    assert resp.status_code == 201
    assert resp.get_json()["request_id"] == "req-abc-123"


def test_create_idempotent_replay_returns_200_with_location():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    key = f"idem-{uuid.uuid4()}"

    first = client.post(
        f"/actions/{action_id}/executions", json=_create_body(decision_id),
        headers={**HEADERS, "Idempotency-Key": key},
    )
    second = client.post(
        f"/actions/{action_id}/executions", json=_create_body(decision_id),
        headers={**HEADERS, "Idempotency-Key": key},
    )

    assert first.status_code == 201
    assert second.status_code == 200  # replay, not a fresh insert
    assert second.get_json()["execution_id"] == first.get_json()["execution_id"]
    assert second.headers["Location"] == f"/executions/{first.get_json()['execution_id']}"


def test_create_idempotency_conflict_returns_409():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    key = f"idem-{uuid.uuid4()}"

    client.post(
        f"/actions/{action_id}/executions", json=_create_body(decision_id, executor_id="tool-1"),
        headers={**HEADERS, "Idempotency-Key": key},
    )
    conflict = client.post(
        f"/actions/{action_id}/executions", json=_create_body(decision_id, executor_id="tool-2"),
        headers={**HEADERS, "Idempotency-Key": key},
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"


def test_different_keys_cannot_fork_one_decision_attempt():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)

    first = _create(
        client, action_id, decision_id,
        headers={**HEADERS, "Idempotency-Key": "idem-root-one"},
    )
    second = _create(
        client, action_id, decision_id,
        headers={**HEADERS, "Idempotency-Key": "idem-root-two"},
    )

    assert first.status_code == 201
    assert second.status_code == 409
    assert second.get_json()["error"]["code"] == "execution_attempt_conflict"
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1


def test_create_missing_api_key_401():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    resp = client.post(f"/actions/{action_id}/executions", json=_create_body(decision_id))
    assert resp.status_code == 401
    assert resp.get_json()["error"]["code"] == "missing_api_key"


def test_create_missing_idempotency_key_400_without_persistence():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)

    resp = _create(client, action_id, decision_id, headers=HEADERS)

    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "idempotency_key_required"
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0


@pytest.mark.parametrize("key", [" ", "x" * 257, "bad\x7fkey", "caf\N{LATIN SMALL LETTER E WITH ACUTE}"])
def test_create_invalid_idempotency_key_400(key):
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)

    resp = _create(
        client, action_id, decision_id,
        headers={**HEADERS, "Idempotency-Key": key},
    )

    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] in {
        "idempotency_key_required", "invalid_idempotency_key",
    }


def test_create_invalid_auth_scheme_rejected_even_with_legacy_key():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    resp = client.post(
        f"/actions/{action_id}/executions", json=_create_body(decision_id),
        headers={"Authorization": "Token abc", "X-Voscus-API-Key": "test-key"},
    )
    assert resp.status_code == 401
    assert resp.get_json()["error"]["code"] == "invalid_auth_scheme"


def test_create_missing_required_field_400():
    app = _app()
    client = app.test_client()
    action_id, _decision_id = _seed(app)
    resp = client.post(
        f"/actions/{action_id}/executions",
        json={"executor_type": "claude_code", "executor_id": "tool-1"},  # no decision_id
        headers={**HEADERS, "Idempotency-Key": "idem-missing-field"},
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_create_unknown_field_rejected():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    resp = _create(client, action_id, decision_id, surprise="nope")
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_create_body_request_id_rejected_as_unknown_field():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    resp = _create(client, action_id, decision_id, request_id="req-in-body")
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_create_server_owned_field_rejected():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    resp = _create(client, action_id, decision_id, status="succeeded")
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_create_action_not_found_404():
    app = _app()
    client = app.test_client()
    _action_id, decision_id = _seed(app)
    missing = str(uuid.uuid4())
    resp = _create(client, missing, decision_id)
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "action_not_found"


def test_create_decision_not_found_404():
    app = _app()
    client = app.test_client()
    action_id, _decision_id = _seed(app)
    resp = _create(client, action_id, str(uuid.uuid4()))
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "decision_not_found"


def test_create_decision_action_mismatch_409():
    app = _app()
    client = app.test_client()
    action_a, _decision_a = _seed(app)
    _action_b, decision_b = _seed(app)
    resp = _create(client, action_a, decision_b)  # decision_b belongs to action_b
    assert resp.status_code == 409
    assert resp.get_json()["error"]["code"] == "decision_action_mismatch"


def test_create_ownership_mismatch_403():
    app = _app()
    client = app.test_client()
    # Action owned by a different agent than the presented key maps to.
    action_id, decision_id = _seed(app, agent_id="other-agent")
    resp = _create(client, action_id, decision_id)
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "agent_id_mismatch"


def test_create_project_not_found_404():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)  # canonical project is NULL
    resp = _create(client, action_id, decision_id, project_id=str(uuid.uuid4()))
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "project_not_found"


def test_create_null_project_when_none_supplied():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    resp = _create(client, action_id, decision_id)
    assert resp.status_code == 201
    assert resp.get_json()["project_id"] is None


# ---------------------------------------------------------------------------
# Transition (PATCH)
# ---------------------------------------------------------------------------


def _new_execution(client, action_id, decision_id):
    return _create(client, action_id, decision_id).get_json()["execution_id"]


def test_full_lifecycle_authorize_start_complete():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)

    a = _patch(client, eid, "authorize")
    assert a.status_code == 200 and a.get_json()["status"] == "authorized"

    s, lease = _start(client, eid)
    assert s.status_code == 200 and s.get_json()["status"] == "executing"

    reclaim = client.post(
        f"/executions/{eid}/lease", json={"lease_owner": lease["lease_owner"]},
        headers=HEADERS,
    )
    assert reclaim.status_code == 409
    assert reclaim.get_json()["error"]["code"] == "execution_outcome_unknown"

    c = _patch(client, eid, "complete", succeeded=True, result_summary="done",
               result_reference="commit:abc", lease=lease)
    assert c.status_code == 200
    body = c.get_json()
    assert body["status"] == "succeeded"
    assert body["result_summary"] == "done"
    assert body["result_reference"] == "commit:abc"


def test_claim_and_heartbeat_return_server_owned_lease_state():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")

    claim = client.post(
        f"/executions/{eid}/lease", json={"lease_owner": "remote-worker"}, headers=HEADERS,
    )
    assert claim.status_code == 200
    body = claim.get_json()
    assert body["execution_id"] == eid
    assert body["lease_owner"] == "remote-worker"
    assert body["fencing_token"] == 1
    assert body["lease_expires_at"] and body["execution_deadline_at"]

    heartbeat = client.post(
        f"/executions/{eid}/lease/heartbeat",
        json={"lease": {
            "lease_owner": body["lease_owner"], "fencing_token": body["fencing_token"],
        }},
        headers=HEADERS,
    )
    assert heartbeat.status_code == 200
    assert heartbeat.get_json()["fencing_token"] == body["fencing_token"]


def test_live_claim_excludes_other_remote_worker_and_stale_token_cannot_start():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    lease = _claim(client, eid, owner="worker-a")

    busy = client.post(
        f"/executions/{eid}/lease", json={"lease_owner": "worker-b"}, headers=HEADERS,
    )
    assert busy.status_code == 409
    assert busy.get_json()["error"]["code"] == "execution_lease_busy"

    stale = _patch(
        client, eid, "start",
        lease={"lease_owner": lease["lease_owner"], "fencing_token": lease["fencing_token"] + 1},
    )
    assert stale.status_code == 409
    assert stale.get_json()["error"]["code"] == "execution_lease_fenced"
    assert app.config["VOSCUS_EXECUTION_SERVICE"].get_execution(eid).status.value == "authorized"


def test_execution_lease_routes_enforce_action_owner():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app, agent_id="other-agent")
    svc = app.config["VOSCUS_EXECUTION_SERVICE"]
    execution = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="remote", executor_id="worker", request_id="seed-exec",
        idempotency_key="idem-lease-owner",
    )
    svc.authorize_execution(execution.execution_id)
    response = client.post(
        f"/executions/{execution.execution_id}/lease",
        json={"lease_owner": "attacker"}, headers=HEADERS,
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "agent_id_mismatch"


def test_fail_requires_failure_code():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    resp = _patch(client, eid, "fail", succeeded=False, lease=lease)  # no failure_code
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_fail_transition_records_failure():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    resp = _patch(client, eid, "fail", succeeded=False, failure_code="tool_error",
                  failure_summary="boom", lease=lease)
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "failed"
    assert body["failure_code"] == "tool_error"


def test_complete_with_contradictory_succeeded_rejected():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    resp = _patch(client, eid, "complete", succeeded=False, lease=lease)
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_fail_with_contradictory_succeeded_rejected():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    resp = _patch(client, eid, "fail", succeeded=True, failure_code="x", lease=lease)
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_transition_metadata_field_rejected():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    resp = _patch(
        client, eid, "complete", succeeded=True, metadata={"k": "v"}, lease=lease,
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_mark_timed_out_rejects_result_fields():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    resp = _patch(
        client, eid, "mark_timed_out", observed_effects={"reason": "x"}, lease=lease,
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_operation_and_expected_status_rejected_as_unknown():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    resp = client.patch(
        f"/executions/{eid}",
        json={"transition": "authorize", "operation": "authorize", "expected_status": "pending"},
        headers=HEADERS,
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_unknown_transition_verb_rejected():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    resp = _patch(client, eid, "explode")
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_request"


def test_invalid_source_state_returns_invalid_execution_transition():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    # Dispatch-capable transitions fail closed before reaching the state matrix.
    resp = _patch(client, eid, "start")
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "execution_lease_required"


def test_repeated_terminal_transition_is_fenced_after_owner_is_cleared():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "authorize")
    _started, lease = _start(client, eid)
    _patch(client, eid, "complete", succeeded=True, lease=lease)
    again = _patch(client, eid, "complete", succeeded=True, lease=lease)
    assert again.status_code == 409
    assert again.get_json()["error"]["code"] == "execution_lease_fenced"


def test_retry_route_creates_new_attempt_and_requires_idempotency_key():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    _patch(client, eid, "fail", succeeded=False, failure_code="confirmed_failure")

    missing_key = client.post(f"/executions/{eid}/retry", json={}, headers=HEADERS)
    assert missing_key.status_code == 400
    assert missing_key.get_json()["error"]["code"] == "idempotency_key_required"

    response = client.post(
        f"/executions/{eid}/retry", json={},
        headers={**HEADERS, "Idempotency-Key": "retry-operation-1"},
    )
    assert response.status_code == 201
    body = response.get_json()
    assert body["status"] == "pending"
    assert body["retry_of_execution_id"] == eid
    assert body["attempt_number"] == 2
    assert body["action_id"] == action_id


def test_retry_route_enforces_action_owner():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app, agent_id="other-agent")
    svc = app.config["VOSCUS_EXECUTION_SERVICE"]
    previous = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="seed-exec",
        idempotency_key="idem-retry-owner",
    )
    svc.fail_execution(previous.execution_id, failure_code="confirmed")
    response = client.post(
        f"/executions/{previous.execution_id}/retry", json={},
        headers={**HEADERS, "Idempotency-Key": "retry-cross-owner"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "agent_id_mismatch"


def test_authorize_escalate_without_approval_returns_approval_required():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app, escalate=True)
    eid = _new_execution(client, action_id, decision_id)
    resp = _patch(client, eid, "authorize")
    assert resp.status_code == 409
    assert resp.get_json()["error"]["code"] == "approval_required"


def test_patch_execution_not_found_404():
    app = _app()
    client = app.test_client()
    _seed(app)
    resp = _patch(client, str(uuid.uuid4()), "authorize")
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "execution_not_found"


def test_patch_ownership_enforced():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app, agent_id="other-agent")
    # Seed the execution directly through the service (bypassing ownership) so we
    # can prove the PATCH route rejects a non-owner.
    svc = app.config["VOSCUS_EXECUTION_SERVICE"]
    execution = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="seed-exec",
        idempotency_key="idem-patch-owner",
    )
    resp = _patch(client, execution.execution_id, "authorize")
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "agent_id_mismatch"


def test_stale_state_maps_by_type_not_message(monkeypatch):
    """The mapper must resolve ExecutionStaleStateError -> stale_execution_state
    by exception TYPE, independent of the message wording."""
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)

    svc = app.config["VOSCUS_EXECUTION_SERVICE"]

    def _raise_stale(*_a, **_k):
        raise ExecutionStaleStateError("totally different wording here")

    monkeypatch.setattr(svc, "authorize_execution", _raise_stale)
    resp = _patch(client, eid, "authorize")
    assert resp.status_code == 409
    assert resp.get_json()["error"]["code"] == "stale_execution_state"


def test_unexpected_service_error_maps_to_safe_500(monkeypatch):
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    svc = app.config["VOSCUS_EXECUTION_SERVICE"]

    def _boom(*_a, **_k):
        raise RuntimeError("internal secret detail")

    monkeypatch.setattr(svc, "authorize_execution", _boom)
    resp = _patch(client, eid, "authorize")
    assert resp.status_code == 500
    body = resp.get_json()
    assert body["error"]["code"] == "internal_error"
    assert "secret" not in body["error"]["message"]


# ---------------------------------------------------------------------------
# Get
# ---------------------------------------------------------------------------


def test_get_returns_canonical_execution():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    resp = client.get(f"/executions/{eid}", headers=HEADERS)
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["execution_id"] == eid
    assert body["status"] == "pending"
    assert body["request_id"]
    # No audit trail is included on the ordinary GET.
    assert "audit" not in body


def test_get_missing_execution_404():
    app = _app()
    client = app.test_client()
    _seed(app)
    resp = client.get(f"/executions/{uuid.uuid4()}", headers=HEADERS)
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "execution_not_found"


def test_get_requires_auth():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app)
    eid = _new_execution(client, action_id, decision_id)
    resp = client.get(f"/executions/{eid}")
    assert resp.status_code == 401


def test_get_ownership_enforced():
    app = _app()
    client = app.test_client()
    action_id, decision_id = _seed(app, agent_id="other-agent")
    svc = app.config["VOSCUS_EXECUTION_SERVICE"]
    execution = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="seed-exec",
        idempotency_key="idem-get-owner",
    )
    resp = client.get(f"/executions/{execution.execution_id}", headers=HEADERS)
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "agent_id_mismatch"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
