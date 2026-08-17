"""request_decision: live evaluation plus authenticated lifecycle linkage."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import evaluation_body, make_client, sample_action
from voscus_sdk.interceptors.idempotency import IDEMPOTENCY_KEY_HEADER
from voscus_sdk.models.decisions import DecisionOutcome, EvaluationResponse


def test_request_decision_builds_post_decisions_and_parses():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json=evaluation_body(decision="ALLOW"))

    with make_client(handler) as client:
        result = client.request_decision(
            sample_action(), idempotency_key="idem-request-decision"
        )

    assert captured["path"] == "/decisions"
    assert captured["body"] == {"action": sample_action()}
    assert isinstance(result, EvaluationResponse)
    assert result.decision is DecisionOutcome.ALLOW


@pytest.mark.parametrize(
    "decision,expected",
    [("ALLOW", False), ("WARN", False), ("ESCALATE", True), ("BLOCK", False)],
)
def test_requires_approval_true_only_for_escalate(decision, expected):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=evaluation_body(decision=decision))

    with make_client(handler) as client:
            result = client.request_decision(
                sample_action(), idempotency_key=f"idem-{decision.lower()}"
            )

    assert result.requires_approval is expected


def test_lifecycle_ids_are_sent_as_top_level_server_linkage():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        captured["query"] = dict(request.url.params)
        return httpx.Response(200, json=evaluation_body())

    action = sample_action()
    with make_client(handler) as client:
        client.request_decision(
            action, session_id="sess_1", run_id="run_1",
            idempotency_key="idem-linked-decision",
        )

    assert set(captured["body"].keys()) == {"action", "session_id", "run_id"}
    assert captured["body"]["action"] == action
    assert captured["body"]["session_id"] == "sess_1"
    assert captured["body"]["run_id"] == "run_1"
    assert captured["query"] == {}


def test_explicit_idempotency_key_is_propagated():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["idem"] = request.headers.get(IDEMPOTENCY_KEY_HEADER)
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        client.request_decision(sample_action(), idempotency_key="idem_fixed")

    assert captured["idem"] == "idem_fixed"


def test_request_decision_delegates_from_top_level_wrapper():
    # The top-level wrapper must forward to decisions.request with no added logic.
    calls: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["path"] = request.url.path
        return httpx.Response(200, json=evaluation_body(decision="ESCALATE"))

    with make_client(handler) as client:
        via_wrapper = client.request_decision(
            sample_action(), session_id="s", idempotency_key="idem-wrapper"
        )
        via_resource = client.decisions.request(
            sample_action(), session_id="s", idempotency_key="idem-resource"
        )

    assert calls["path"] == "/decisions"
    assert via_wrapper.requires_approval is True
    assert via_resource.requires_approval is True
