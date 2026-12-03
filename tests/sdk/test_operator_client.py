"""Named-operator SDK authentication and recovery contract regressions."""

from __future__ import annotations

import json

import httpx

from voscus_sdk import VoscusOperatorClient
from voscus_sdk.models.approvals import ApprovalStatus


def _recovery_body(**overrides):
    body = {
        "operation_ref": "op_deadbeef", "kind": "unknown",
        "principal_id": "agent-1", "project_id": "project-1",
        "operation": "filesystem.write", "status": "unknown",
        "action_id": "action-1", "decision_id": "decision-1",
        "approval_id": "approval-1", "execution_id": "execution-1",
        "external_correlation_id": None,
        "external_state_evidence": {"source": "trusted-read"},
    }
    body.update(overrides)
    return body


def test_operator_client_approval_uses_authenticated_identity_not_body_reviewer():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["headers"] = request.headers
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "approval_id": "approval-1", "status": "approved",
            "reviewer": "operator-alice",
        })

    with VoscusOperatorClient(
        operator_key="operator-secret", base_url="https://voscus.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        approval = client.approvals.approve("approval-1", reason="reviewed")

    assert captured["headers"]["X-Voscus-Admin-Key"] == "operator-secret"
    assert "Authorization" not in captured["headers"]
    assert captured["body"] == {"reason": "reviewed"}
    assert approval.status is ApprovalStatus.APPROVED


def test_recovery_client_supplies_dual_auth_and_project_scope():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["headers"] = request.headers
        return httpx.Response(200, json={"operations": [_recovery_body()]})

    with VoscusOperatorClient(
        operator_key="operator-secret", agent_api_key="agent-secret",
        base_url="https://voscus.test", default_project_key="project-1",
        transport=httpx.MockTransport(handler),
    ) as client:
        operations = client.recovery.list()

    assert captured["headers"]["X-Voscus-Admin-Key"] == "operator-secret"
    assert captured["headers"]["Authorization"] == "Bearer agent-secret"
    assert captured["headers"]["X-Voscus-Project-Key"] == "project-1"
    assert operations[0].operation_ref == "op_deadbeef"


def test_recovery_mutations_are_idempotency_keyed_and_typed():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_recovery_body(status="succeeded"))

    with VoscusOperatorClient(
        operator_key="operator-secret", agent_api_key="agent-secret",
        base_url="https://voscus.test", transport=httpx.MockTransport(handler),
    ) as client:
        reconciled = client.recovery.reconcile("op_deadbeef", idempotency_key="reconcile-1")
        resolved = client.recovery.resolve(
            "op_deadbeef", outcome="succeeded", reason="trusted verification",
            evidence={"source": "provider-read-api", "reference": "request/1",
                      "observed_at": "2026-08-02T12:00:00+00:00", "digest": "a" * 64},
            idempotency_key="resolve-1",
        )

    assert [request.headers["Idempotency-Key"] for request in requests] == [
        "reconcile-1", "resolve-1",
    ]
    assert json.loads(requests[1].content)["evidence"]["digest"] == "a" * 64
    assert reconciled.status == resolved.status == "succeeded"


def test_recovery_observation_is_dual_authenticated_and_typed():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["request"] = request
        return httpx.Response(200, json={
            "operation_ref": "gh_deadbeef", "outcome": "succeeded",
            "evidence": {
                "source": "github_api", "reference": "github:o/r:pull/1",
                "observed_at": "2026-08-02T12:00:00+00:00",
                "digest": "a" * 64,
                # How strongly the observation ties that state to the operation.
                # An operator is being asked to accept a judgment, so the basis
                # for it travels with the descriptor.
                "attribution": "preflight_transition",
            },
        })

    with VoscusOperatorClient(
        operator_key="operator-secret", agent_api_key="agent-secret",
        base_url="https://voscus.test", default_project_key="project-1",
        transport=httpx.MockTransport(handler),
    ) as client:
        observation = client.recovery.observe_evidence("gh_deadbeef")

    request = captured["request"]
    assert request.method == "GET"
    assert request.url.path == "/recovery/operations/gh_deadbeef/evidence"
    assert request.headers["X-Voscus-Admin-Key"] == "operator-secret"
    assert request.headers["Authorization"] == "Bearer agent-secret"
    assert observation.outcome == "succeeded"
    assert observation.evidence["digest"] == "a" * 64


def test_operator_client_repr_never_discloses_credentials():
    client = VoscusOperatorClient(
        operator_key="operator-secret", agent_api_key="agent-secret",
        base_url="https://voscus.test", transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={})
        ),
    )
    try:
        rendered = repr(client)
        assert "operator-secret" not in rendered
        assert "agent-secret" not in rendered
    finally:
        client.close()
