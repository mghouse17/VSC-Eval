"""Bearer auth header attachment and key non-disclosure guarantees."""

from __future__ import annotations

import logging

import httpx

from tests.sdk.support import API_KEY, evaluation_body, make_client, sample_action
from voscus_sdk.exceptions import VoscusAuthenticationError
from voscus_sdk.interceptors.request_id import REQUEST_ID_HEADER
from voscus_sdk.transport.authentication import BearerAuth


def test_bearer_authorization_header_is_attached():
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["authorization"] = request.headers.get("Authorization", "")
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        client.decisions.evaluate(sample_action())

    assert captured["authorization"] == f"Bearer {API_KEY}"


def test_every_attempt_carries_a_fresh_request_id_header():
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["request_id"] = request.headers.get(REQUEST_ID_HEADER, "")
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        client.decisions.evaluate(sample_action())

    assert captured["request_id"].startswith("req_")


def test_api_key_never_appears_in_repr():
    auth = BearerAuth(API_KEY)
    assert API_KEY not in repr(auth)
    assert "***" in repr(auth)


def test_api_key_never_appears_in_exception_text():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"error": {"code": "invalid_api_key", "message": "Invalid API key"},
                  "request_id": "req_x"},
        )

    with make_client(handler) as client:
        try:
            client.decisions.evaluate(sample_action())
        except VoscusAuthenticationError as exc:
            assert API_KEY not in str(exc)
            assert API_KEY not in repr(exc)
        else:  # pragma: no cover - must raise
            raise AssertionError("expected VoscusAuthenticationError")


def test_api_key_never_appears_in_logs(caplog):
    caplog.set_level(logging.DEBUG, logger="voscus_sdk")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler, log_payloads=True) as client:
        client.decisions.evaluate(sample_action())

    combined = "\n".join(record.getMessage() for record in caplog.records)
    combined += "\n" + "\n".join(str(getattr(r, "__dict__", "")) for r in caplog.records)
    assert API_KEY not in combined
    assert f"Bearer {API_KEY}" not in combined
