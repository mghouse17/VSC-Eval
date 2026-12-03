"""`POST /decisions` returns the approval an ESCALATE decision created.

Contract under test (docs/api.md, POST /decisions response):
- `approval_id` is present on every outcome and non-null IF AND ONLY IF the
  decision is ESCALATE;
- it is the persisted escalation for THIS decision (never fabricated), readable
  through the approvals API;
- an idempotent replay returns the same `approval_id` and creates no second
  approval;
- `/evaluate` (preview) never returns one.
"""

from __future__ import annotations

import uuid

import pytest

from tests.factories import make_action_dict
from tests.test_decisions_route import _OUTCOME_ACTIONS, DecisionTestConfig
from voscus.app import create_app


def _setup():
    app = create_app(DecisionTestConfig)
    return app.test_client(), app.config["VOSCUS_DB_SERVICE"].connection


def _agent_headers(idempotency_key: str | None = None):
    return {
        "X-Voscus-API-Key": "test-key",
        "Idempotency-Key": idempotency_key or f"idem-{uuid.uuid4()}",
    }


def _payload(outcome: str):
    return {"action": make_action_dict(agent_id="test-agent", **_OUTCOME_ACTIONS[outcome])}


@pytest.mark.parametrize("outcome", ["ALLOW", "WARN", "ESCALATE", "BLOCK"])
def test_approval_id_is_present_and_non_null_iff_escalate(outcome):
    client, _ = _setup()
    resp = client.post("/decisions", json=_payload(outcome), headers=_agent_headers())

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["decision"] == outcome
    assert "approval_id" in body
    if outcome == "ESCALATE":
        assert isinstance(body["approval_id"], str) and body["approval_id"]
    else:
        assert body["approval_id"] is None


def test_escalate_approval_id_is_the_persisted_approval_for_this_decision():
    client, conn = _setup()
    body = client.post(
        "/decisions", json=_payload("ESCALATE"), headers=_agent_headers()
    ).get_json()

    row = conn.execute(
        "SELECT escalation_id, decision_id, status FROM escalations"
    ).fetchall()
    assert len(row) == 1
    assert row[0]["escalation_id"] == body["approval_id"]
    assert row[0]["decision_id"] == body["decision_id"]
    assert row[0]["status"] == "pending"

    approval = client.get(
        f"/approvals/{body['approval_id']}",
        headers={"X-Voscus-Admin-Key": "admin-secret"},
    )
    assert approval.status_code == 200
    detail = approval.get_json()
    assert detail["approval_id"] == body["approval_id"]
    assert detail["decision_id"] == body["decision_id"]


def test_replay_returns_same_approval_id_and_creates_no_second_approval():
    client, conn = _setup()
    key = f"idem-{uuid.uuid4()}"
    payload = _payload("ESCALATE")

    first = client.post("/decisions", json=payload, headers=_agent_headers(key)).get_json()
    second = client.post("/decisions", json=payload, headers=_agent_headers(key)).get_json()

    assert first["approval_id"]
    assert second["approval_id"] == first["approval_id"]
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 1


def test_evaluate_preview_never_returns_approval_id():
    client, conn = _setup()
    resp = client.post(
        "/evaluate", json=_payload("ESCALATE"),
        headers={"X-Voscus-API-Key": "test-key"},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["decision"] == "ESCALATE"
    assert "approval_id" not in body
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0


# ---------------------------------------------------------------------------
# Agents read their OWN approval (GET /approvals/{id} with the agent key).
# Contract (docs/approvals.md "Agent read access"): read-only, own approvals
# only, non-disclosing 404 otherwise, canonical envelope never the operator
# detail view; list/approve/reject stay operator-only.
# ---------------------------------------------------------------------------


class TwoAgentConfig(DecisionTestConfig):
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent", "other-key": "other-agent"}


def _escalate_as(client, api_key: str, agent_id: str) -> dict:
    payload = {"action": make_action_dict(agent_id=agent_id, **_OUTCOME_ACTIONS["ESCALATE"])}
    resp = client.post(
        "/decisions", json=payload,
        headers={"X-Voscus-API-Key": api_key, "Idempotency-Key": f"idem-{uuid.uuid4()}"},
    )
    assert resp.status_code == 200
    return resp.get_json()


@pytest.mark.parametrize("auth_header", [
    {"Authorization": "Bearer test-key"},
    {"X-Voscus-API-Key": "test-key"},
])
def test_agent_reads_own_approval_envelope(auth_header):
    client = create_app(TwoAgentConfig).test_client()
    created = _escalate_as(client, "test-key", "test-agent")

    resp = client.get(f"/approvals/{created['approval_id']}", headers=auth_header)

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["approval_id"] == created["approval_id"]
    assert body["decision_id"] == created["decision_id"]
    assert body["action_id"] == created["action_id"]
    assert body["status"] == "pending"
    assert "expiration" in body and body["request_id"]
    # Never the operator detail view.
    for operator_only in ("history", "human_summary", "technical_details",
                          "requesting_agent", "decision_context", "risk_dimensions"):
        assert operator_only not in body


def test_other_agents_approval_is_indistinguishable_from_unknown():
    client = create_app(TwoAgentConfig).test_client()
    created = _escalate_as(client, "test-key", "test-agent")
    headers = {"Authorization": "Bearer other-key"}

    foreign = client.get(f"/approvals/{created['approval_id']}", headers=headers)
    unknown = client.get(f"/approvals/{uuid.uuid4()}", headers=headers)

    assert foreign.status_code == unknown.status_code == 404
    assert foreign.get_json()["error"] == unknown.get_json()["error"] == {
        "code": "approval_not_found", "message": "Approval not found",
    }


def test_invalid_agent_key_is_rejected():
    client = create_app(TwoAgentConfig).test_client()
    created = _escalate_as(client, "test-key", "test-agent")
    resp = client.get(
        f"/approvals/{created['approval_id']}", headers={"Authorization": "Bearer nope"}
    )
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "invalid_api_key"


def test_agent_key_cannot_list_or_resolve_approvals():
    client = create_app(TwoAgentConfig).test_client()
    created = _escalate_as(client, "test-key", "test-agent")
    agent = {"Authorization": "Bearer test-key"}

    listing = client.get("/approvals?status=pending", headers=agent)
    approve = client.post(
        f"/approvals/{created['approval_id']}/approve", json={"reason": "self"}, headers=agent,
    )

    assert listing.status_code == 401 and approve.status_code == 401
    assert listing.get_json()["error"]["code"] == "missing_admin_key"
    assert approve.get_json()["error"]["code"] == "missing_admin_key"
    still = client.get(f"/approvals/{created['approval_id']}", headers=agent).get_json()
    assert still["status"] == "pending"


def test_admin_key_keeps_operator_detail_view_even_with_agent_header():
    client = create_app(TwoAgentConfig).test_client()
    created = _escalate_as(client, "test-key", "test-agent")
    resp = client.get(
        f"/approvals/{created['approval_id']}",
        headers={"X-Voscus-Admin-Key": "admin-secret", "Authorization": "Bearer other-key"},
    )
    assert resp.status_code == 200
    assert "history" in resp.get_json()


def test_agent_sees_resolution_after_operator_approves():
    client = create_app(TwoAgentConfig).test_client()
    created = _escalate_as(client, "test-key", "test-agent")
    approved = client.post(
        f"/approvals/{created['approval_id']}/approve", json={"reason": "looks fine"},
        headers={"X-Voscus-Admin-Key": "admin-secret"},
    )
    assert approved.status_code == 200

    body = client.get(
        f"/approvals/{created['approval_id']}", headers={"Authorization": "Bearer test-key"}
    ).get_json()
    assert body["status"] == "approved"
