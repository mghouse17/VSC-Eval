"""Tests for shared route support helpers."""

from flask import Flask

from voscus.routes.support import (
    AuthResult,
    AuthenticatedPrincipal,
    RequestDataResult,
    authorize_admin,
    check_agent_api_key,
    load_json_object_request,
    require_admin_principal,
    require_agent_for_action,
)


def _app() -> Flask:
    app = Flask(__name__)
    app.config["VOSCUS_AGENT_KEYS"] = {"agent-key": "agent-1"}
    app.config["VOSCUS_ADMIN_KEY"] = "admin-key"
    return app


def test_check_agent_api_key_returns_principal_for_valid_key():
    app = _app()

    with app.test_request_context(headers={"X-Voscus-API-Key": "agent-key"}):
        result = check_agent_api_key()

    assert isinstance(result, AuthResult)
    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")


def test_check_agent_api_key_matches_second_key_in_multi_key_config():
    app = Flask(__name__)
    app.config["VOSCUS_AGENT_KEYS"] = {"first-key": "agent-first", "second-key": "agent-second"}
    app.config["VOSCUS_ADMIN_KEY"] = "admin-key"

    with app.test_request_context(headers={"X-Voscus-API-Key": "second-key"}):
        result = check_agent_api_key()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-second")


def test_check_agent_api_key_rejects_invalid_key_even_with_multiple_configured():
    app = Flask(__name__)
    app.config["VOSCUS_AGENT_KEYS"] = {"key-a": "agent-a", "key-b": "agent-b"}
    app.config["VOSCUS_ADMIN_KEY"] = "admin-key"

    with app.test_request_context(headers={"X-Voscus-API-Key": "not-a-key"}):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 403


def test_check_agent_api_key_returns_error_for_missing_key():
    app = _app()

    with app.test_request_context():
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401


def test_authorize_admin_returns_principal_for_valid_key():
    app = _app()

    with app.test_request_context(headers={"X-Voscus-Admin-Key": "admin-key"}):
        result = authorize_admin()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="admin", id="admin")


def test_authorize_admin_returns_error_for_wrong_key():
    app = _app()

    with app.test_request_context(headers={"X-Voscus-Admin-Key": "wrong"}):
        result = authorize_admin()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 403


def test_load_json_object_request_returns_data_for_object_body():
    app = _app()

    with app.test_request_context(json={"action": {"id": "123"}}):
        result = load_json_object_request(required_fields=("action",))

    assert isinstance(result, RequestDataResult)
    assert result.error is None
    assert result.data == {"action": {"id": "123"}}


def test_load_json_object_request_returns_error_for_missing_required_field():
    app = _app()

    with app.test_request_context(json={}):
        result = load_json_object_request(required_fields=("action",))

    assert result.data is None
    assert result.error is not None
    assert result.error.status_code == 400


def test_require_agent_for_action_accepts_matching_agent():
    principal = AuthenticatedPrincipal(kind="agent", id="agent-1")

    result = require_agent_for_action(principal, {"agent_id": "agent-1"})

    assert result.error is None
    assert result.principal == principal


def test_require_agent_for_action_rejects_mismatched_agent():
    app = _app()
    principal = AuthenticatedPrincipal(kind="agent", id="agent-1")

    with app.app_context():
        result = require_agent_for_action(principal, {"agent_id": "other-agent"})

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 403


def test_require_agent_for_action_defers_non_mapping_to_schema_validation():
    principal = AuthenticatedPrincipal(kind="agent", id="agent-1")

    result = require_agent_for_action(principal, "not-a-dict")

    assert result.error is None
    assert result.principal == principal


def test_require_admin_principal_accepts_admin():
    principal = AuthenticatedPrincipal(kind="admin", id="admin")

    result = require_admin_principal(principal)

    assert result.error is None
    assert result.principal == principal


def test_require_admin_principal_rejects_agent():
    app = _app()
    principal = AuthenticatedPrincipal(kind="agent", id="agent-1")

    with app.app_context():
        result = require_admin_principal(principal)

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 403
