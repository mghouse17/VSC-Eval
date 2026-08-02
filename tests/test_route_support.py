"""Tests for shared route support helpers."""

import hashlib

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


def test_check_agent_api_key_accepts_sha256_verifier_but_not_verifier_text():
    app = Flask(__name__)
    verifier = "sha256:" + hashlib.sha256(b"agent-secret").hexdigest()
    app.config["VOSCUS_AGENT_KEYS"] = {verifier: "agent-1"}

    with app.test_request_context(headers={"X-Voscus-API-Key": "agent-secret"}):
        accepted = check_agent_api_key()
    with app.test_request_context(headers={"X-Voscus-API-Key": verifier}):
        rejected = check_agent_api_key()

    assert accepted.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")
    assert rejected.error is not None
    assert rejected.error.status_code == 403


def test_check_agent_api_key_returns_error_for_missing_key():
    app = _app()

    with app.test_request_context():
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401


def _error_code(result: AuthResult) -> str:
    body = result.error.get_json(force=True)
    return body["error"]["code"]


def test_check_agent_api_key_accepts_bearer_authorization():
    app = _app()

    with app.test_request_context(headers={"Authorization": "Bearer agent-key"}):
        result = check_agent_api_key()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")


def test_check_agent_api_key_bearer_scheme_is_case_insensitive():
    app = _app()

    with app.test_request_context(headers={"Authorization": "bearer agent-key"}):
        result = check_agent_api_key()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")


def test_check_agent_api_key_rejects_non_bearer_authorization_scheme():
    app = _app()

    with app.test_request_context(headers={"Authorization": "Basic agent-key"}):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401
    assert _error_code(result) == "invalid_auth_scheme"


def test_check_agent_api_key_rejects_bearer_without_token():
    app = _app()

    with app.test_request_context(headers={"Authorization": "Bearer"}):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401
    assert _error_code(result) == "invalid_auth_scheme"


def test_check_agent_api_key_accepts_matching_dual_headers():
    app = _app()

    with app.test_request_context(
        headers={"Authorization": "Bearer agent-key", "X-Voscus-API-Key": "agent-key"}
    ):
        result = check_agent_api_key()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")


def test_check_agent_api_key_rejects_conflicting_dual_headers():
    app = _app()

    with app.test_request_context(
        headers={"Authorization": "Bearer agent-key", "X-Voscus-API-Key": "other-key"}
    ):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 400
    assert _error_code(result) == "conflicting_auth"


def test_check_agent_api_key_bearer_invalid_key_is_403():
    app = _app()

    with app.test_request_context(headers={"Authorization": "Bearer not-a-key"}):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 403
    assert _error_code(result) == "invalid_api_key"


def test_check_agent_api_key_empty_authorization_treated_as_missing():
    app = _app()

    with app.test_request_context(headers={"Authorization": "   "}):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401
    assert _error_code(result) == "missing_api_key"


# ---------------------------------------------------------------------------
# Frozen dual-header resolution (anti-bypass). A PRESENT but invalid
# Authorization header NEVER falls back to a valid X-Voscus-API-Key; an ABSENT
# or EMPTY Authorization is treated as absent, so legacy auth is honored. These
# lock the security-critical distinction with exact header values.
# ---------------------------------------------------------------------------


def test_invalid_authorization_scheme_never_falls_back_to_legacy_key():
    """A present, non-Bearer Authorization is rejected even when a VALID legacy
    key is also supplied — the valid X-Voscus-API-Key must not rescue it."""
    app = _app()

    with app.test_request_context(
        headers={"Authorization": "Basic agent-key", "X-Voscus-API-Key": "agent-key"}
    ):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401
    assert _error_code(result) == "invalid_auth_scheme"


def test_bearer_without_token_never_falls_back_to_legacy_key():
    """A present but malformed Bearer (no token) still blocks legacy fallback."""
    app = _app()

    with app.test_request_context(
        headers={"Authorization": "Bearer", "X-Voscus-API-Key": "agent-key"}
    ):
        result = check_agent_api_key()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 401
    assert _error_code(result) == "invalid_auth_scheme"


def test_empty_authorization_with_legacy_key_authenticates_via_legacy():
    """An explicitly EMPTY Authorization is 'absent', not 'invalid' — the legacy
    X-Voscus-API-Key IS honored."""
    app = _app()

    with app.test_request_context(
        headers={"Authorization": "", "X-Voscus-API-Key": "agent-key"}
    ):
        result = check_agent_api_key()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")


def test_whitespace_only_authorization_with_legacy_key_authenticates_via_legacy():
    """A whitespace-only Authorization resolves to 'absent' via the server's
    .strip() check, so the legacy key is honored.

    The Werkzeug/Flask test client preserves "   " distinctly from an empty
    value (request.headers.get returns "   ", not normalized to ""), so this is
    a genuinely separate input from the empty case above.
    """
    app = _app()

    with app.test_request_context(
        headers={"Authorization": "   ", "X-Voscus-API-Key": "agent-key"}
    ):
        result = check_agent_api_key()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(kind="agent", id="agent-1")


def test_authorize_admin_returns_principal_for_valid_key():
    app = _app()

    with app.test_request_context(headers={"X-Voscus-Admin-Key": "admin-key"}):
        result = authorize_admin()

    assert result.error is None
    assert result.principal == AuthenticatedPrincipal(
        kind="admin", id="shared:legacy-admin",
    )


def test_authorize_admin_returns_error_for_wrong_key():
    app = _app()

    with app.test_request_context(headers={"X-Voscus-Admin-Key": "wrong"}):
        result = authorize_admin()

    assert result.principal is None
    assert result.error is not None
    assert result.error.status_code == 403


def test_authorize_admin_accepts_sha256_verifier_but_not_verifier_text():
    app = Flask(__name__)
    verifier = "sha256:" + hashlib.sha256(b"operator-secret").hexdigest()
    app.config["VOSCUS_OPERATOR_KEYS"] = {verifier: "operator-1"}
    app.config["VOSCUS_ADMIN_KEY"] = None

    with app.test_request_context(headers={"X-Voscus-Admin-Key": "operator-secret"}):
        accepted = authorize_admin()
    with app.test_request_context(headers={"X-Voscus-Admin-Key": verifier}):
        rejected = authorize_admin()

    assert accepted.principal == AuthenticatedPrincipal(kind="admin", id="operator-1")
    assert rejected.error is not None
    assert rejected.error.status_code == 403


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
