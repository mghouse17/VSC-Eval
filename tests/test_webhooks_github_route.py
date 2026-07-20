"""Tests for the verified GitHub webhook ingress (POST /webhooks/github, F-01)."""

from __future__ import annotations

import json

from tests.integration_support import WEBHOOK_SECRET, make_push_payload, sign_github_body
from voscus.app import create_app
from voscus.config import Config


class WebhookTestConfig(Config):
    TESTING = True
    VOSCUS_GITHUB_WEBHOOK_SECRET = WEBHOOK_SECRET
    VOSCUS_POLICY_PATH = "policies/default.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


class NoSecretConfig(WebhookTestConfig):
    VOSCUS_GITHUB_WEBHOOK_SECRET = None


def _app(config=WebhookTestConfig):
    app = create_app(config)
    return app.test_client(), app.config["VOSCUS_DB_SERVICE"].connection


def _post(client, payload, *, delivery_id="wh-1", event_type="push",
          sign=True, secret=WEBHOOK_SECRET, bad_signature=None):
    body = json.dumps(payload).encode("utf-8")
    headers = {"X-GitHub-Event": event_type, "X-GitHub-Delivery": delivery_id}
    if bad_signature is not None:
        headers["X-Hub-Signature-256"] = bad_signature
    elif sign:
        headers["X-Hub-Signature-256"] = sign_github_body(body, secret)
    return client.post(
        "/webhooks/github", data=body, headers=headers, content_type="application/json"
    )


def _count(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


# ---------------------------------------------------------------------------
# F-01 core: a signed webhook produces a persisted connector-observed decision
# ---------------------------------------------------------------------------


def test_valid_signed_push_persists_connector_observed_decision():
    client, conn = _app()
    response = _post(client, make_push_payload(modified=("README.md",)), delivery_id="wh-core")

    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "processed"
    assert body["facts_source"] == "connector_observed"
    assert "action_id" in body
    assert "request_id" in body

    assert _count(conn, "actions") == 1
    assert _count(conn, "decisions") == 1

    meta = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert json.loads(meta["metadata_json"])["facts_source"] == "connector_observed"


# ---------------------------------------------------------------------------
# Idempotency: GitHub retries the same delivery
# ---------------------------------------------------------------------------


def test_replayed_delivery_is_idempotent():
    client, conn = _app()
    payload = make_push_payload(modified=("README.md",))

    first = _post(client, payload, delivery_id="wh-dup")
    second = _post(client, payload, delivery_id="wh-dup")

    assert first.status_code == 200
    assert first.get_json()["status"] == "processed"
    assert second.status_code == 200
    assert second.get_json()["status"] == "duplicate"

    assert _count(conn, "actions") == 1  # no duplicate record


# ---------------------------------------------------------------------------
# Authentication — the signature is the sole authenticator
# ---------------------------------------------------------------------------


def test_invalid_signature_rejected_with_no_rows():
    client, conn = _app()
    response = _post(
        client, make_push_payload(modified=("README.md",)),
        bad_signature="sha256=" + "z" * 64,
    )
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "invalid_signature"
    assert _count(conn, "actions") == 0


def test_missing_signature_rejected():
    client, conn = _app()
    response = _post(client, make_push_payload(modified=("README.md",)), sign=False)
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "invalid_signature"
    assert _count(conn, "actions") == 0


def test_wrong_secret_signature_rejected():
    client, conn = _app()
    response = _post(
        client, make_push_payload(modified=("README.md",)), secret="the-wrong-secret"
    )
    assert response.status_code == 401
    assert _count(conn, "actions") == 0


def test_secret_not_configured_returns_503():
    client, conn = _app(NoSecretConfig)
    response = _post(client, make_push_payload(modified=("README.md",)))
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "webhook_not_configured"
    assert _count(conn, "actions") == 0


# ---------------------------------------------------------------------------
# Ignored / invalid events
# ---------------------------------------------------------------------------


def test_unsupported_event_type_is_ignored():
    client, conn = _app()
    response = _post(
        client, make_push_payload(modified=("README.md",)),
        event_type="workflow_run", delivery_id="wh-unsupported",
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "ignored"
    assert _count(conn, "actions") == 0


def test_malformed_json_body_rejected():
    client, conn = _app()
    raw = b"not json"
    response = client.post(
        "/webhooks/github",
        data=raw,
        headers={
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "wh-badjson",
            "X-Hub-Signature-256": sign_github_body(raw),
        },
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_webhook"
    assert _count(conn, "actions") == 0


def test_missing_required_field_rejected():
    client, conn = _app()
    payload = make_push_payload(modified=("README.md",))
    del payload["repository"]  # normalization needs repository.full_name
    response = _post(client, payload, delivery_id="wh-missing")
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_webhook"
    assert _count(conn, "actions") == 0
