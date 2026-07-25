"""Model parsing: enum strictness, datetime tz-awareness, unknown-field capture."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from tests.sdk.support import evaluation_body
from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.approvals import Approval, ApprovalStatus
from voscus_sdk.models.common import ResponseMeta, parse_datetime, parse_enum
from voscus_sdk.models.decisions import DecisionOutcome, EvaluationResponse
from voscus_sdk.models.executions import Execution, ExecutionStatus


def _meta(body: dict) -> ResponseMeta:
    return ResponseMeta(
        request_id=body.get("request_id"), idempotency_key=None, status_code=200, raw=body
    )


@pytest.mark.parametrize("value", ["ALLOW", "WARN", "ESCALATE", "BLOCK"])
def test_decision_outcomes_parse(value):
    body = evaluation_body(decision=value)
    parsed = EvaluationResponse.from_response(body, meta=_meta(body))
    assert parsed.decision is DecisionOutcome(value)


def test_require_approval_decision_is_rejected():
    body = evaluation_body(decision="REQUIRE_APPROVAL")
    with pytest.raises(VoscusValidationError):
        EvaluationResponse.from_response(body, meta=_meta(body))


def test_evaluation_response_parses_persisted_ids():
    """POST /decisions returns action_id/decision_id; the model exposes them."""
    body = evaluation_body(action_id="act-123", decision_id="dec-456")
    parsed = EvaluationResponse.from_response(body, meta=_meta(body))
    assert parsed.action_id == "act-123"
    assert parsed.decision_id == "dec-456"


def test_evaluation_response_ids_are_none_when_absent():
    """POST /evaluate (preview, no persistence) omits the ids; they parse as None."""
    body = evaluation_body()
    parsed = EvaluationResponse.from_response(body, meta=_meta(body))
    assert parsed.action_id is None
    assert parsed.decision_id is None


def test_unknown_execution_status_is_rejected():
    with pytest.raises(VoscusValidationError):
        parse_enum(ExecutionStatus, "levitating", field="status")


def test_known_execution_status_parses():
    assert parse_enum(ExecutionStatus, "executing", field="status") is ExecutionStatus.EXECUTING


def test_parse_datetime_returns_tz_aware_utc():
    dt = parse_datetime("2026-07-22T12:00:00Z", field="ts")
    assert dt is not None
    assert dt.tzinfo is not None
    assert dt.utcoffset() == timezone.utc.utcoffset(None)
    assert dt == datetime(2026, 7, 22, 12, 0, 0, tzinfo=timezone.utc)


def test_parse_datetime_naive_is_assumed_utc():
    dt = parse_datetime("2026-07-22T12:00:00", field="ts")
    assert dt is not None and dt.tzinfo is not None


def test_parse_datetime_rejects_garbage():
    with pytest.raises(VoscusValidationError):
        parse_datetime("not-a-date", field="ts")


def test_unknown_optional_fields_are_preserved_in_raw():
    body = evaluation_body()
    body["some_future_field"] = {"nested": 1}
    body["risk_scores"]["future_metric"] = 0.9
    parsed = EvaluationResponse.from_response(body, meta=_meta(body))
    # Top-level unknown preserved via meta.raw.
    assert parsed.meta.raw["some_future_field"] == {"nested": 1}
    # Nested unknown preserved in the sub-model's raw.
    assert parsed.risk_scores.raw["future_metric"] == 0.9


def test_evaluation_response_prefers_body_request_id():
    body = evaluation_body(request_id="req_from_body")
    meta = ResponseMeta(
        request_id="req_from_attempt", idempotency_key=None, status_code=200, raw=body
    )
    parsed = EvaluationResponse.from_response(body, meta=meta)
    assert parsed.request_id == "req_from_body"


def test_approval_parses_status_and_timestamps():
    body = {
        "approval_id": "ap_1",
        "decision_id": "dec_1",
        "action_id": "act_1",
        "status": "approved",
        "reviewer": "alice",
        "requested_at": "2026-07-22T10:00:00Z",
        "responded_at": "2026-07-22T11:00:00Z",
    }
    approval = Approval.from_response(body, meta=_meta(body))
    assert approval.status is ApprovalStatus.APPROVED
    assert approval.requested_at is not None and approval.requested_at.tzinfo is not None
    assert approval.reviewer == "alice"


def test_execution_parses_status_and_preserves_unknown_in_raw():
    body = {
        "execution_id": "ex_1",
        "action_id": "act_1",
        "status": "executing",
        "started_at": "2026-07-22T12:00:05Z",
        "brand_new_server_field": 42,
    }
    execution = Execution.from_response(body, meta=_meta(body))
    assert execution.status is ExecutionStatus.EXECUTING
    assert execution.started_at is not None and execution.started_at.tzinfo is not None
    assert execution.meta.raw["brand_new_server_field"] == 42
