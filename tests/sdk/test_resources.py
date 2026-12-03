"""Resource request-building, response parsing, and error-envelope mapping."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import (
    error_body,
    evaluation_body,
    execution_lease_body,
    make_client,
    sample_action,
)
from voscus_sdk.exceptions import (
    VoscusApprovalAlreadyConsumedError,
    VoscusApprovalNotAuthorizableError,
    VoscusExecutionAttemptConflictError,
    VoscusExecutionTransitionError,
    VoscusExecutionLeaseError,
    VoscusIdempotencyConflictError,
    VoscusNotFoundError,
    VoscusPolicyNotLoadedError,
    VoscusRateLimitError,
    VoscusServerError,
    VoscusValidationError,
)
from voscus_sdk.interceptors.idempotency import IDEMPOTENCY_KEY_HEADER
from voscus_sdk.models.approvals import ApprovalStatus
from voscus_sdk.models.decisions import DecisionOutcome, EvaluationResponse
from voscus_sdk.models.common import ResponseMeta
from voscus_sdk.models.executions import (
    ExecutionCreateRequest,
    ExecutionLease,
    ExecutionResultRequest,
    ExecutionStatus,
)


def _execution_lease() -> ExecutionLease:
    body = execution_lease_body()
    return ExecutionLease.from_response(
        body,
        meta=ResponseMeta(
            request_id="req_lease", idempotency_key=None, status_code=200, raw=body,
        ),
    )


# ---------------------------------------------------------------------------
# decisions (live endpoints)
# ---------------------------------------------------------------------------


def test_decisions_evaluate_builds_post_evaluate_and_parses():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json=evaluation_body(decision="WARN"))

    with make_client(handler) as client:
        result = client.decisions.evaluate(sample_action())

    assert captured["method"] == "POST"
    assert captured["path"] == "/evaluate"
    assert captured["body"] == {"action": sample_action()}
    assert isinstance(result, EvaluationResponse)
    assert result.decision is DecisionOutcome.WARN


def test_decisions_create_builds_post_decisions_with_idempotency_key():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["idem"] = request.headers.get(IDEMPOTENCY_KEY_HEADER)
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        client.decisions.create(sample_action(), idempotency_key="idem_abc")

    assert captured["path"] == "/decisions"
    assert captured["idem"] == "idem_abc"


def test_decisions_create_without_key_is_rejected_before_http():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["has_idem"] = IDEMPOTENCY_KEY_HEADER in request.headers
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        with pytest.raises(TypeError):
            client.decisions.create(sample_action())

    assert captured == {}


@pytest.mark.parametrize(
    "key", ["", " ", "x" * 257, "bad\x7fkey", "caf\N{LATIN SMALL LETTER E WITH ACUTE}"],
)
def test_decisions_create_invalid_key_is_rejected_before_http(key):
    called = []

    def handler(request: httpx.Request) -> httpx.Response:
        called.append(request)
        return httpx.Response(500)

    with make_client(handler) as client:
        with pytest.raises(VoscusValidationError):
            client.decisions.create(sample_action(), idempotency_key=key)

    assert not called


# ---------------------------------------------------------------------------
# approvals (server route pending -> 404 today; parsing proven via mocks)
# ---------------------------------------------------------------------------


def test_approvals_get_maps_404_to_not_found():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json=error_body("not_found", "no such approval"))

    with make_client(handler) as client:
        with pytest.raises(VoscusNotFoundError):
            client.approvals.get("ap_missing")


def test_approvals_list_targets_endpoint_and_parses_mocked_body():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["query"] = dict(request.url.params)
        body = {
            "approvals": [
                {"approval_id": "ap_1", "status": "pending"},
                {"approval_id": "ap_2", "status": "approved"},
            ],
            "request_id": "req_x",
        }
        return httpx.Response(200, json=body)

    with make_client(handler, default_project_key="proj_42") as client:
        approvals = client.approvals.list(status="pending")

    assert captured["path"] == "/approvals"
    # No project filter is sent. GET /approvals is an operator route that reads
    # every approval in the deployment and accepts no project argument, so the
    # project_id query param this used to send was silently discarded by the
    # server while reading, here, like a filter that worked.
    assert captured["query"] == {"status": "pending"}
    assert [a.approval_id for a in approvals] == ["ap_1", "ap_2"]
    assert approvals[1].status is ApprovalStatus.APPROVED


def test_approvals_approve_builds_post_and_parses():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        captured["has_idem"] = IDEMPOTENCY_KEY_HEADER in request.headers
        return httpx.Response(
            200, json={"approval_id": "ap_1", "status": "approved", "reviewer": "bob"}
        )

    with make_client(handler) as client:
        approval = client.approvals.approve("ap_1", reason="lgtm")

    assert captured["path"] == "/approvals/ap_1/approve"
    assert captured["body"] == {"reason": "lgtm"}
    assert captured["has_idem"] is True  # auto-generated idempotency key
    assert approval.status is ApprovalStatus.APPROVED


# ---------------------------------------------------------------------------
# executions (server route pending -> 404 today; parsing proven via mocks)
# ---------------------------------------------------------------------------


def test_executions_get_maps_404_to_not_found():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json=error_body("not_found", "no such execution"))

    with make_client(handler) as client:
        with pytest.raises(VoscusNotFoundError):
            client.executions.get("ex_missing")


def test_executions_create_targets_action_scoped_endpoint():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            201,
            json={"execution_id": "ex_1", "action_id": "act_1", "status": "pending"},
        )

    req = ExecutionCreateRequest(executor_type="connector", executor_id="gh1")
    with make_client(handler, default_project_key="proj_9") as client:
        execution = client.executions.create(
            "act_1", req, idempotency_key="idem_execution_create"
        )

    assert captured["method"] == "POST"
    assert captured["path"] == "/actions/act_1/executions"
    assert captured["body"]["executor_type"] == "connector"
    # The client default is a caller-facing project KEY; this body field is a
    # durable project_id the server validates against the action's Project.
    # Injecting the key here built a request that could only 404, so the
    # default is deliberately NOT applied to it.
    assert "project_id" not in captured["body"]
    assert execution.status is ExecutionStatus.PENDING


def test_executions_transition_builds_patch_with_verb():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200, json={"execution_id": "ex_1", "status": "executing"}
        )

    with make_client(handler) as client:
        execution = client.executions.start("ex_1", lease=_execution_lease())

    assert captured["method"] == "PATCH"
    assert captured["path"] == "/executions/ex_1"
    assert captured["body"] == {
        "transition": "start",
        "lease": {"lease_owner": "sdk:test-worker", "fencing_token": 1},
    }
    assert execution.status is ExecutionStatus.EXECUTING


def test_executions_claim_and_heartbeat_propagate_fenced_reference():
    requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append({
            "method": request.method,
            "path": request.url.path,
            "body": json.loads(request.content),
        })
        body = execution_lease_body(lease_owner="remote-worker", fencing_token=7)
        return httpx.Response(200, json=body)

    with make_client(handler) as client:
        lease = client.executions.claim("ex_1", lease_owner="remote-worker")
        renewed = client.executions.heartbeat(lease)

    assert lease.fencing_token == 7 and renewed.fencing_token == 7
    assert requests == [
        {
            "method": "POST", "path": "/executions/ex_1/lease",
            "body": {"lease_owner": "remote-worker"},
        },
        {
            "method": "POST", "path": "/executions/ex_1/lease/heartbeat",
            "body": {"lease": {"lease_owner": "remote-worker", "fencing_token": 7}},
        },
    ]


def test_execution_lease_for_another_execution_is_rejected_before_http():
    called = []

    def handler(request: httpx.Request) -> httpx.Response:
        called.append(request)
        return httpx.Response(500)

    with make_client(handler) as client:
        with pytest.raises(VoscusValidationError):
            client.executions.start("ex_other", lease=_execution_lease())
    assert not called


def test_executions_complete_serializes_result_payload():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"execution_id": "ex_1", "status": "succeeded"})

    result = ExecutionResultRequest(succeeded=True, result_summary="done", result_reference="url")
    with make_client(handler) as client:
        execution = client.executions.complete("ex_1", result, lease=_execution_lease())

    assert captured["body"]["transition"] == "complete"
    assert captured["body"]["succeeded"] is True
    assert captured["body"]["result_summary"] == "done"
    assert execution.status is ExecutionStatus.SUCCEEDED


def test_executions_transition_maps_transition_error_code():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            409, json=error_body("invalid_execution_transition", "cannot start")
        )

    with make_client(handler) as client:
        with pytest.raises(VoscusExecutionTransitionError):
            client.executions.start("ex_1", lease=_execution_lease())


# ---------------------------------------------------------------------------
# server-error envelope mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status,code,expected",
    [
        (500, "engine_error", VoscusServerError),
        (500, "persistence_error", VoscusServerError),
        (503, "policy_not_loaded", VoscusPolicyNotLoadedError),
        (503, "api_keys_not_configured", VoscusPolicyNotLoadedError),
        (429, "rate_limited", VoscusRateLimitError),
        (409, "idempotency_conflict", VoscusIdempotencyConflictError),
        (409, "execution_attempt_conflict", VoscusExecutionAttemptConflictError),
        (409, "execution_lease_fenced", VoscusExecutionLeaseError),
        # An approval is a single-use execution authorization.
        (409, "approval_already_consumed", VoscusApprovalAlreadyConsumedError),
        (409, "approval_superseded", VoscusApprovalNotAuthorizableError),
        (409, "approval_stale_policy", VoscusApprovalNotAuthorizableError),
        (409, "approval_conditions_unsupported", VoscusApprovalNotAuthorizableError),
        (409, "approval_binding_mismatch", VoscusApprovalNotAuthorizableError),
        (409, "approval_capability_unrecoverable", VoscusApprovalNotAuthorizableError),
        (409, "approval_rejected", VoscusApprovalNotAuthorizableError),
        (409, "approval_cancelled", VoscusApprovalNotAuthorizableError),
        (409, "approval_not_approved", VoscusApprovalNotAuthorizableError),
        (409, "approval_not_authorizable", VoscusApprovalNotAuthorizableError),
        # 403, yet NOT VoscusAuthenticationError: the API key was accepted and
        # it is the approval that cannot authorize, so re-authenticating is not
        # the fix. Code overrides are consulted before the status ladder.
        (403, "approval_provenance_unverified", VoscusApprovalNotAuthorizableError),
    ],
)
def test_error_envelopes_map_to_typed_exceptions(status, code, expected):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=error_body(code, "boom", request_id="req_z"))

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(expected) as excinfo:
            client.decisions.evaluate(sample_action())
    assert excinfo.value.code == code
    assert excinfo.value.request_id == "req_z"
    assert excinfo.value.status_code == status
