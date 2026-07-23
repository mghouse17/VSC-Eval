"""Structured logging fields, secret redaction, and payload gating."""

from __future__ import annotations

import logging

import httpx

from tests.sdk.support import API_KEY, evaluation_body, make_client, sample_action
from voscus_sdk.logging import REDACTED, is_sensitive_key, redact


def test_redact_strips_secrets_but_keeps_safe_identifiers():
    payload = {
        "Authorization": "Bearer abc",
        "api_key": "vsk_live_secret",
        "token": "t0ken",
        "nested": {"secret": "s", "cookie": "c", "safe": "ok"},
        "idempotency_key": "idem_123",
        "request_id": "req_123",
        "agent_id": "agent-1",
    }
    out = redact(payload)
    assert out["Authorization"] == REDACTED
    assert out["api_key"] == REDACTED
    assert out["token"] == REDACTED
    assert out["nested"]["secret"] == REDACTED
    assert out["nested"]["cookie"] == REDACTED
    assert out["nested"]["safe"] == "ok"
    # Non-secret tracing identifiers survive.
    assert out["idempotency_key"] == "idem_123"
    assert out["request_id"] == "req_123"
    assert out["agent_id"] == "agent-1"


def test_is_sensitive_key_classification():
    assert is_sensitive_key("Authorization")
    assert is_sensitive_key("api_key")
    assert is_sensitive_key("X-Voscus-API-Key")
    assert is_sensitive_key("admin_key")
    assert not is_sensitive_key("idempotency_key")
    assert not is_sensitive_key("request_id")
    assert not is_sensitive_key("status_code")


def test_redact_does_not_mutate_input():
    original = {"api_key": "secret", "nested": {"token": "t"}}
    redact(original)
    assert original["api_key"] == "secret"
    assert original["nested"]["token"] == "t"


def test_structured_fields_present_on_success(caplog):
    caplog.set_level(logging.INFO, logger="voscus_sdk")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        client.decisions.evaluate(sample_action())

    responses = [r for r in caplog.records if r.getMessage() == "voscus_sdk.response"]
    assert responses, "expected a voscus_sdk.response record"
    rec = responses[-1]
    assert rec.status_code == 200
    assert rec.method == "POST"
    assert rec.path == "/evaluate"
    assert isinstance(rec.request_id, str) and rec.request_id.startswith("req_")


def test_payload_is_omitted_unless_log_payloads_enabled(caplog):
    caplog.set_level(logging.DEBUG, logger="voscus_sdk")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:  # log_payloads defaults to False
        client.decisions.evaluate(sample_action())

    request_records = [r for r in caplog.records if r.getMessage() == "voscus_sdk.request"]
    assert request_records
    assert all(not hasattr(r, "payload") for r in request_records)


def test_payload_is_recursively_redacted_when_enabled(caplog):
    caplog.set_level(logging.DEBUG, logger="voscus_sdk")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=evaluation_body())

    action = sample_action()
    action["secret_token"] = "should-be-hidden"
    with make_client(handler, log_payloads=True) as client:
        client.decisions.evaluate(action)

    request_records = [r for r in caplog.records if r.getMessage() == "voscus_sdk.request"]
    assert request_records
    logged_payload = request_records[-1].payload
    assert logged_payload["action"]["secret_token"] == REDACTED
    # The rest of the payload is intact.
    assert logged_payload["action"]["agent_id"] == "test-agent"


def test_api_key_absent_from_all_log_output(caplog):
    caplog.set_level(logging.DEBUG, logger="voscus_sdk")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler, log_payloads=True) as client:
        client.decisions.evaluate(sample_action())

    for record in caplog.records:
        assert API_KEY not in str(record.__dict__)
