"""report_execution_started / report_execution_result — pending-contract fixtures.

These prove SDK-side request construction, dispatch, metadata merge, and error
mapping. They do NOT assert that a live server exposes the routes or implements
idempotent-creation / CAS / stale-state / repeated-transition semantics — those are
future server contracts.
"""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import (
    error_body,
    execution_body,
    execution_lease_body,
    make_client,
    make_executions,
)
from voscus_sdk.exceptions import (
    VoscusApprovalAlreadyConsumedError,
    VoscusExecutionAttemptConflictError,
    VoscusExecutionTransitionError,
    VoscusNotFoundError,
    VoscusValidationError,
)
from voscus_sdk.interceptors.idempotency import IDEMPOTENCY_KEY_HEADER
from voscus_sdk.models.common import ResponseMeta
from voscus_sdk.models.executions import ExecutionLease, ExecutionStatus


def _lease() -> ExecutionLease:
    body = execution_lease_body()
    return ExecutionLease.from_response(
        body,
        meta=ResponseMeta(
            request_id="req_lease", idempotency_key=None, status_code=200, raw=body,
        ),
    )


def _started_handler(record: list[httpx.Request]):
    """Drive create(PENDING) → authorize(AUTHORIZED) → start(EXECUTING)."""

    def handler(request: httpx.Request) -> httpx.Response:
        request.read()
        record.append(request)
        body = json.loads(request.content) if request.content else {}
        if request.method == "POST" and request.url.path.endswith("/executions"):
            return httpx.Response(201, json=execution_body(status="pending"))
        if request.method == "POST" and request.url.path.endswith("/lease"):
            return httpx.Response(200, json=execution_lease_body())
        if request.method == "PATCH":
            verb = body.get("transition")
            if verb == "authorize":
                return httpx.Response(200, json=execution_body(status="authorized"))
            if verb == "start":
                return httpx.Response(200, json=execution_body(status="executing"))
        return httpx.Response(400, json=error_body("unexpected", "unexpected call"))

    return handler


# ---------------------------------------------------------------------------
# report_started: compose + metadata merge + server-confirmed EXECUTING
# ---------------------------------------------------------------------------


def test_report_started_composes_create_authorize_start():
    record: list[httpx.Request] = []
    executions = make_executions(_started_handler(record))
    result = executions.report_started(
        action_id="act_1", decision_id="dec_1",
        executor_type="connector", executor_id="gh1",
        external_execution_id="tool-call-123", idempotency_key="idem_create",
    )
    assert result.status is ExecutionStatus.EXECUTING  # server-confirmed, not fabricated
    assert [(r.method, r.url.path) for r in record] == [
        ("POST", "/actions/act_1/executions"),
        ("PATCH", "/executions/ex_1"),
        ("POST", "/executions/ex_1/lease"),
        ("PATCH", "/executions/ex_1"),
    ]
    create_body = json.loads(record[0].content)
    assert create_body["executor_type"] == "connector"
    assert create_body["decision_id"] == "dec_1"
    assert create_body["metadata"]["external_execution_id"] == "tool-call-123"
    # idempotency key seeds the create step.
    assert record[0].headers.get(IDEMPOTENCY_KEY_HEADER) == "idem_create"


def test_report_started_metadata_is_copied_not_mutated():
    record: list[httpx.Request] = []
    executions = make_executions(_started_handler(record))
    caller_metadata = {"team": "infra"}
    executions.report_started(
        action_id="act_1", decision_id="dec_1",
        executor_type="connector", executor_id="gh1",
        external_execution_id="ext-1", metadata=caller_metadata,
        idempotency_key="idem-metadata-copy",
    )
    assert caller_metadata == {"team": "infra"}  # never mutated
    create_body = json.loads(record[0].content)
    assert create_body["metadata"] == {"team": "infra", "external_execution_id": "ext-1"}


def test_report_started_matching_external_id_in_metadata_is_accepted():
    record: list[httpx.Request] = []
    executions = make_executions(_started_handler(record))
    executions.report_started(
        action_id="act_1", decision_id="dec_1",
        executor_type="connector", executor_id="gh1",
        external_execution_id="ext-1", metadata={"external_execution_id": "ext-1"},
        idempotency_key="idem-matching-external",
    )
    assert json.loads(record[0].content)["metadata"]["external_execution_id"] == "ext-1"


def test_report_started_conflicting_external_id_raises_before_http():
    record: list[httpx.Request] = []
    executions = make_executions(_started_handler(record))
    with pytest.raises(VoscusValidationError):
        executions.report_started(
            action_id="act_1", decision_id="dec_1",
                executor_type="connector", executor_id="gh1",
                external_execution_id="ext-B", metadata={"external_execution_id": "ext-A"},
                idempotency_key="idem-conflicting-external",
        )
    assert not record  # validated before any network call


def test_report_started_maps_pending_contract_stale_state_error():
    # The (pending) start transition returns a stale-state/transition conflict.
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        if request.method == "POST" and request.url.path.endswith("/executions"):
            return httpx.Response(201, json=execution_body(status="pending"))
        if body.get("transition") == "authorize":
            return httpx.Response(200, json=execution_body(status="authorized"))
        if request.method == "POST" and request.url.path.endswith("/lease"):
            return httpx.Response(200, json=execution_lease_body())
        # start -> stale/invalid transition (future server contract; fixture only)
        return httpx.Response(
            409, json=error_body("invalid_execution_transition", "stale state")
        )

    executions = make_executions(handler)
    with pytest.raises(VoscusExecutionTransitionError):
        executions.report_started(
                action_id="act_1", decision_id="dec_1",
                executor_type="connector", executor_id="gh1",
                idempotency_key="idem-stale-start",
        )


# ---------------------------------------------------------------------------
# An approval is a single-use execution authorization
# ---------------------------------------------------------------------------


def test_authorize_maps_a_spent_approval_to_a_typed_exception():
    """The end-to-end shape: a losing Execution authorizing a spent approval.

    Driven through ``executions.authorize`` rather than ``report_started``,
    because report_started always creates (or replays) its OWN execution before
    authorizing — it can never be pointed at the losing execution of a race, so
    it cannot produce this error.
    """
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            409,
            json=error_body(
                "approval_already_consumed",
                "This approval has already authorized an execution.",
                request_id="req_loser",
            ),
        )

    executions = make_executions(handler)
    with pytest.raises(VoscusApprovalAlreadyConsumedError) as excinfo:
        executions.authorize("ex_loser")
    assert excinfo.value.code == "approval_already_consumed"
    assert excinfo.value.request_id == "req_loser"
    assert excinfo.value.status_code == 409


def test_report_started_second_key_is_stopped_by_attempt_linearity():
    """A different key never reaches approval consumption.

    PR 1's one-root-per-Decision rule rejects the second create outright, so the
    honest error here is ``execution_attempt_conflict`` — not
    ``approval_already_consumed``, which the caller never gets a chance to hit.
    """
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        request.read()
        if request.method == "POST" and request.url.path.endswith("/executions"):
            calls.append("create")
            if len(calls) > 1:
                return httpx.Response(
                    409,
                    json=error_body(
                        "execution_attempt_conflict",
                        "The logical execution attempt already exists.",
                    ),
                )
            return httpx.Response(201, json=execution_body(status="pending"))
        body = json.loads(request.content) if request.content else {}
        if body.get("transition") == "authorize":
            return httpx.Response(200, json=execution_body(status="authorized"))
        if request.method == "POST" and request.url.path.endswith("/lease"):
            return httpx.Response(200, json=execution_lease_body())
        return httpx.Response(200, json=execution_body(status="executing"))

    executions = make_executions(handler)
    first = executions.report_started(
        action_id="act_1", decision_id="dec_1", executor_type="connector",
        executor_id="gh1", approval_id="esc_1", idempotency_key="idem-first",
    )
    assert first.status is ExecutionStatus.EXECUTING

    with pytest.raises(VoscusExecutionAttemptConflictError):
        executions.report_started(
            action_id="act_1", decision_id="dec_1", executor_type="connector",
            executor_id="gh1", approval_id="esc_1", idempotency_key="idem-second",
        )
    assert calls == ["create", "create"]


def test_report_started_same_key_after_dispatch_creates_no_second_execution():
    """Replaying the key returns the SAME execution; the transition then refuses.

    The server answers the duplicate create with 200 and the original row, so no
    second Execution exists. Authorizing it again is an invalid transition once
    it is EXECUTING — this is not a clean full-workflow replay, and the SDK
    surfaces that rather than pretending the workflow re-ran.
    """
    creates: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        request.read()
        if request.method == "POST" and request.url.path.endswith("/executions"):
            creates.append(request.headers.get(IDEMPOTENCY_KEY_HEADER, ""))
            # 200, not 201: an idempotent replay of the same logical request.
            return httpx.Response(200, json=execution_body(status="executing"))
        body = json.loads(request.content) if request.content else {}
        if body.get("transition") == "authorize":
            return httpx.Response(
                409,
                json=error_body(
                    "invalid_execution_transition",
                    "The requested transition is not allowed.",
                ),
            )
        return httpx.Response(400, json=error_body("unexpected", "unexpected call"))

    executions = make_executions(handler)
    with pytest.raises(VoscusExecutionTransitionError):
        executions.report_started(
            action_id="act_1", decision_id="dec_1", executor_type="connector",
            executor_id="gh1", approval_id="esc_1", idempotency_key="idem-same",
        )
    assert creates == ["idem-same"]


def test_a_spent_approval_conflict_is_never_retried():
    """409 is terminal: retrying could only ever produce the same answer."""
    attempts: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(
            409, json=error_body("approval_already_consumed", "already spent")
        )

    executions = make_executions(handler)
    with pytest.raises(VoscusApprovalAlreadyConsumedError):
        executions.authorize("ex_loser")
    assert len(attempts) == 1


# ---------------------------------------------------------------------------
# report_result: dispatch by terminal status + validation
# ---------------------------------------------------------------------------


def _capture_patch():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content) if request.content else {}
        return httpx.Response(200, json=execution_body(status="succeeded"))

    return handler, captured


@pytest.mark.parametrize(
    "status,verb",
    [
        (ExecutionStatus.SUCCEEDED, "complete"),
        (ExecutionStatus.CANCELLED, "confirm_cancelled"),
        (ExecutionStatus.TIMED_OUT, "mark_timed_out"),
        (ExecutionStatus.UNKNOWN, "mark_unknown"),
    ],
)
def test_report_result_dispatches_to_transition(status, verb):
    handler, captured = _capture_patch()
    executions = make_executions(handler)
    executions.report_result("ex_1", status=status, lease=_lease())
    assert captured["method"] == "PATCH"
    assert captured["path"] == "/executions/ex_1"
    assert captured["body"]["transition"] == verb


def test_report_result_failed_requires_failure_code():
    handler, _ = _capture_patch()
    executions = make_executions(handler)
    with pytest.raises(VoscusValidationError):
        executions.report_result("ex_1", status=ExecutionStatus.FAILED, lease=_lease())


def test_report_result_failed_dispatches_with_failure_fields():
    handler, captured = _capture_patch()
    executions = make_executions(handler)
    executions.report_result(
        "ex_1", status=ExecutionStatus.FAILED, lease=_lease(), failure_code="E_BOOM",
        failure_summary="it broke", evidence={"log": "..."}, result_metadata={"attempt": 1},
    )
    assert captured["body"]["transition"] == "fail"
    assert captured["body"]["failure_code"] == "E_BOOM"
    assert captured["body"]["observed_effects"] == {"log": "..."}
    assert captured["body"]["metadata"] == {"attempt": 1}


def test_report_result_success_serializes_result_fields():
    handler, captured = _capture_patch()
    executions = make_executions(handler)
    executions.report_result(
        "ex_1", status=ExecutionStatus.SUCCEEDED, lease=_lease(),
        result_summary="done", result_reference="commit:abc123",
    )
    assert captured["body"]["transition"] == "complete"
    assert captured["body"]["result_summary"] == "done"
    assert captured["body"]["result_reference"] == "commit:abc123"


def test_report_result_non_terminal_status_raises_before_http():
    record: list[httpx.Request] = []
    handler, _ = _capture_patch()

    def counting_handler(request: httpx.Request) -> httpx.Response:
        record.append(request)
        return handler(request)

    executions = make_executions(counting_handler)
    with pytest.raises(VoscusValidationError):
        executions.report_result("ex_1", status=ExecutionStatus.EXECUTING, lease=_lease())
    assert not record  # validated before any network call


def test_report_result_non_member_status_raises():
    handler, _ = _capture_patch()
    executions = make_executions(handler)
    with pytest.raises(VoscusValidationError):
        executions.report_result(  # type: ignore[arg-type]
            "ex_1", status="succeeded", lease=_lease()
        )


def test_report_result_maps_pending_contract_terminal_conflict():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            409, json=error_body("invalid_execution_transition", "already terminal")
        )

    executions = make_executions(handler)
    with pytest.raises(VoscusExecutionTransitionError):
        executions.report_result("ex_1", status=ExecutionStatus.SUCCEEDED, lease=_lease())


def test_report_result_maps_pending_contract_404_no_route():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json=error_body("not_found", "no route"))

    executions = make_executions(handler)
    with pytest.raises(VoscusNotFoundError):
        executions.report_result("ex_1", status=ExecutionStatus.SUCCEEDED, lease=_lease())


# ---------------------------------------------------------------------------
# Top-level wrapper delegation
# ---------------------------------------------------------------------------


def test_report_execution_started_wrapper_delegates():
    record: list[httpx.Request] = []
    with make_client(_started_handler(record)) as client:
            result = client.report_execution_started(
                action_id="act_1", decision_id="dec_1",
                executor_type="connector", executor_id="gh1",
                idempotency_key="idem-wrapper-started",
            )
    assert result.status is ExecutionStatus.EXECUTING
    assert len(record) == 4  # create + authorize + claim + start


def test_report_execution_result_wrapper_delegates():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content) if request.content else {}
        return httpx.Response(200, json=execution_body(status="succeeded"))

    with make_client(handler) as client:
        client.report_execution_result(
            "ex_1", status=ExecutionStatus.SUCCEEDED, lease=_lease()
        )
    assert captured["body"]["transition"] == "complete"
