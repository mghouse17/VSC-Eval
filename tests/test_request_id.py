"""Tests for request_id handling in the /decisions route."""

from __future__ import annotations

import json
import re
import uuid

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config


class RequestIdTestConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _setup():
    app = create_app(RequestIdTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    return client, conn


def _block_payload():
    return {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="code_write",
            target_system="github",
            payload={"raw_action": "force_push", "branch": "main"},
        )
    }


def _headers(**extra):
    return {
        "X-Voscus-API-Key": "test-key",
        "Idempotency-Key": f"idem-{uuid.uuid4()}",
        **extra,
    }


# ---------------------------------------------------------------------------
# UUID generation when no request_id provided
# ---------------------------------------------------------------------------


def test_decisions_route_generates_request_id_when_missing():
    client, _ = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    body = response.get_json()
    assert "request_id" in body
    # should be a valid UUID4
    assert uuid.UUID(body["request_id"], version=4)


# ---------------------------------------------------------------------------
# Header: X-Request-ID echoed in response
# ---------------------------------------------------------------------------


def test_decisions_route_echoes_x_request_id_header():
    rid = "my-trace-id-123"
    client, _ = _setup()
    response = client.post(
        "/decisions", json=_block_payload(), headers=_headers(**{"X-Request-ID": rid})
    )
    assert response.status_code == 200
    assert response.get_json()["request_id"] == rid


# ---------------------------------------------------------------------------
# Header overrides body
# ---------------------------------------------------------------------------


def test_decisions_route_prefers_header_request_id_over_body():
    header_rid = "from-header"
    body_rid = "from-body"
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": body_rid}
    response = client.post(
        "/decisions", json=payload, headers=_headers(**{"X-Request-ID": header_rid})
    )
    assert response.status_code == 200
    assert response.get_json()["request_id"] == header_rid


# ---------------------------------------------------------------------------
# Body override when header is absent
# ---------------------------------------------------------------------------


def test_decisions_route_uses_body_request_id_when_header_absent():
    body_rid = "body-trace-id"
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": body_rid}
    response = client.post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 200
    assert response.get_json()["request_id"] == body_rid


# ---------------------------------------------------------------------------
# Header length validation
# ---------------------------------------------------------------------------


def test_decisions_route_rejects_too_long_x_request_id_header():
    long_rid = "a" * 129
    client, _ = _setup()
    response = client.post(
        "/decisions", json=_block_payload(), headers=_headers(**{"X-Request-ID": long_rid})
    )
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["code"] == "invalid_request_id"
    assert "request_id" in body  # error response still carries a generated ID


def test_decisions_route_accepts_128_char_request_id_header():
    exact = "a" * 128
    client, _ = _setup()
    response = client.post(
        "/decisions", json=_block_payload(), headers=_headers(**{"X-Request-ID": exact})
    )
    assert response.status_code == 200
    assert response.get_json()["request_id"] == exact


# ---------------------------------------------------------------------------
# Body length validation
# ---------------------------------------------------------------------------


def test_decisions_route_rejects_too_long_body_request_id():
    long_rid = "b" * 129
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": long_rid}
    response = client.post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


def test_decisions_route_accepts_128_char_body_request_id():
    exact = "b" * 128
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": exact}
    response = client.post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 200
    assert response.get_json()["request_id"] == exact


# ---------------------------------------------------------------------------
# Body type and empty-string validation
# ---------------------------------------------------------------------------


def test_decisions_route_rejects_non_string_body_request_id():
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": 12345}
    response = client.post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


def test_decisions_route_rejects_empty_string_body_request_id():
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": ""}
    response = client.post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


# ---------------------------------------------------------------------------
# ASCII printable character validation
# ---------------------------------------------------------------------------


def test_decisions_route_rejects_control_char_in_header():
    # Use SOH (\x01) — Werkzeug allows it through but our ASCII-printable check rejects it.
    rid_with_ctrl = "trace\x01injected"
    client, _ = _setup()
    response = client.post(
        "/decisions",
        json=_block_payload(),
        headers=_headers(**{"X-Request-ID": rid_with_ctrl}),
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


def test_decisions_route_rejects_control_char_in_body():
    rid_with_null = "trace\x00injected"
    client, _ = _setup()
    payload = {**_block_payload(), "request_id": rid_with_null}
    response = client.post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


# ---------------------------------------------------------------------------
# Error paths carry request_id
# ---------------------------------------------------------------------------


def test_error_response_includes_request_id():
    rid = "error-trace-id"
    client, _ = _setup()
    # missing "action" field → 400 invalid_request
    response = client.post(
        "/decisions", json={}, headers=_headers(**{"X-Request-ID": rid})
    )
    assert response.status_code == 400
    body = response.get_json()
    assert body["request_id"] == rid


def test_auth_error_response_contains_request_id():
    rid = "auth-trace-id"
    client, _ = _setup()
    # wrong API key → 403
    response = client.post(
        "/decisions",
        json=_block_payload(),
        headers={"X-Voscus-API-Key": "wrong-key", "X-Request-ID": rid},
    )
    assert response.status_code == 403
    body = response.get_json()
    assert body["request_id"] == rid


def test_malformed_json_response_contains_request_id():
    rid = "malformed-trace"
    client, _ = _setup()
    response = client.post(
        "/decisions",
        data=b"{not valid json}",
        content_type="application/json",
        headers=_headers(**{"X-Request-ID": rid}),
    )
    assert response.status_code == 400
    body = response.get_json()
    assert body["request_id"] == rid


# ---------------------------------------------------------------------------
# Audit log persistence
# ---------------------------------------------------------------------------


def test_audit_log_includes_request_id():
    rid = "audit-trace-id"
    client, conn = _setup()
    response = client.post(
        "/decisions", json=_block_payload(), headers=_headers(**{"X-Request-ID": rid})
    )
    assert response.status_code == 200
    rows = conn.execute(
        "SELECT metadata_json FROM audit_log ORDER BY created_at, audit_id"
    ).fetchall()
    assert len(rows) >= 2  # action_recorded + decision_recorded
    for row in rows[:2]:
        meta = json.loads(row["metadata_json"])
        assert meta.get("request_id") == rid
