"""Integration tests for the /admin/reload-policy endpoint."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from voscus.app import create_app
from voscus.config import Config
from voscus.engine.policy_engine import PolicyValidationError


class AdminTestConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _setup():
    app = create_app(AdminTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    return client, conn


def _admin_headers():
    return {"X-Voscus-Admin-Key": "admin-secret"}


# ---------------------------------------------------------------------------
# Basic route tests
# ---------------------------------------------------------------------------


def test_admin_reload_policy_returns_ok():
    client, _ = _setup()
    response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert "policy" in body


def test_admin_reload_requires_auth():
    client, _ = _setup()
    response = client.post("/admin/reload-policy")
    assert response.status_code in (401, 403)


def test_admin_reload_wrong_key_returns_error():
    client, _ = _setup()
    response = client.post("/admin/reload-policy", headers={"X-Voscus-Admin-Key": "wrong"})
    assert response.status_code in (401, 403)


# ---------------------------------------------------------------------------
# policy_reloaded audit event tests
# ---------------------------------------------------------------------------


def test_policy_reload_emits_policy_reloaded_audit_event():
    client, conn = _setup()
    response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 200
    rows = conn.execute(
        "SELECT * FROM audit_log WHERE event_type = 'policy_reloaded'"
    ).fetchall()
    assert len(rows) == 1
    row = rows[0]
    assert row["actor_type"] == "admin"
    assert row["actor_id"] == "admin"
    assert row["action_id"] is None
    assert row["entry_hash"] is not None


def test_policy_reload_metadata_includes_old_and_new_version():
    client, conn = _setup()
    response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 200
    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'policy_reloaded'"
    ).fetchone()
    assert row is not None
    meta = json.loads(row["metadata_json"])
    assert "old_policy_version" in meta
    assert "new_policy_version" in meta
    assert "policy_name" in meta
    assert meta["audit_schema_version"] == "1.0"


def test_failed_policy_reload_does_not_emit_audit_event():
    client, conn = _setup()
    with patch(
        "voscus.policy_provider.load_policy_file",
        side_effect=PolicyValidationError("bad policy"),
    ):
        response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 422
    rows = conn.execute(
        "SELECT * FROM audit_log WHERE event_type = 'policy_reloaded'"
    ).fetchall()
    assert len(rows) == 0


def test_policy_reload_event_is_included_in_hash_chain():
    from voscus.db.audit_hash import verify_audit_chain

    client, conn = _setup()
    response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 200

    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count >= 1


# ---------------------------------------------------------------------------
# Response sanitization
# ---------------------------------------------------------------------------


def test_admin_reload_failure_does_not_leak_policy_path():
    client, _ = _setup()
    fake_path = r"C:\secret\internal\policy.yaml"
    with patch(
        "voscus.policy_provider.load_policy_file",
        side_effect=PolicyValidationError(f"Cannot read policy file: {fake_path}"),
    ):
        response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 422
    body = response.get_json()
    assert body["error"]["code"] == "reload_failed"
    response_text = response.get_data(as_text=True)
    assert fake_path not in response_text
    assert r"C:\secret" not in response_text
    assert "policy.yaml" not in response_text
    assert "Policy reload failed" in body["error"]["message"]


# ---------------------------------------------------------------------------
# Edge cases (Task 4.7)
# ---------------------------------------------------------------------------


def test_admin_reload_returns_503_when_provider_missing():
    app = create_app(AdminTestConfig)
    app.config["VOSCUS_POLICY_PROVIDER"] = None
    response = app.test_client().post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "policy_not_loaded"


def test_admin_reload_succeeds_when_db_service_absent():
    """Reload must succeed even with no database configured (audit is optional)."""
    app = create_app(AdminTestConfig)
    app.config["VOSCUS_DB_SERVICE"] = None
    response = app.test_client().post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_admin_reload_succeeds_when_audit_write_fails():
    """An audit-log write failure must never fail the reload itself."""
    app = create_app(AdminTestConfig)
    client = app.test_client()
    with patch.object(
        app.config["VOSCUS_DB_SERVICE"],
        "log_policy_reloaded",
        side_effect=RuntimeError("audit write blew up"),
    ):
        response = client.post("/admin/reload-policy", headers=_admin_headers())
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"
