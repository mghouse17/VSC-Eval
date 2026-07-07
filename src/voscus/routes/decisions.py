"""Decision evaluation endpoint."""

from __future__ import annotations

import logging
import re as _re
from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.db import DatabaseService
from voscus.engine.action_schema import Action, ActionValidationError
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.orchestrator import EvaluationContext, EvaluationError, evaluate_action
from voscus.engine.policy_engine import PolicyEvaluationStats, PolicyValidationError
from voscus.engine.risk_engine import RiskEngineError
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import (
    check_agent_api_key,
    error_response,
    load_json_object_request,
    require_agent_for_action,
)

_log = logging.getLogger(__name__)

decisions_blueprint = Blueprint("decisions", __name__)

# ASCII printable characters only (0x20 space through 0x7E tilde).
# Rejects control characters (newlines, carriage returns, null bytes, etc.)
# before they can reach audit logs or downstream systems.
_REQUEST_ID_RE = _re.compile(r"^[\x20-\x7E]+$")
_REQUEST_ID_MAX_LEN = 128


def _inject_rid(response, request_id: str):
    """Patch request_id into the JSON body of an existing Response object."""
    body = response.get_json(force=True, silent=True)
    if isinstance(body, dict):
        body["request_id"] = request_id
        new_response = jsonify(body)
        new_response.status_code = response.status_code
        return new_response
    return response


def _make_rid_error(status: int, code: str, message: str, request_id: str):
    response = error_response(status, code, message)
    return _inject_rid(response, request_id)


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


@decisions_blueprint.post("/decisions")
def create_decision():  # pylint: disable=too-many-return-statements
    # --- Step 1: Extract/validate request_id from header BEFORE auth ---
    # This ensures every response — including auth failures — carries a stable request_id.
    _header_rid = request.headers.get("X-Request-ID", "").strip()
    if _header_rid:
        if len(_header_rid) > _REQUEST_ID_MAX_LEN:
            return _make_rid_error(
                400, "invalid_request_id",
                "X-Request-ID must not exceed 128 characters",
                str(uuid4()),
            )
        if not _REQUEST_ID_RE.match(_header_rid):
            return _make_rid_error(
                400, "invalid_request_id",
                "X-Request-ID must contain only printable ASCII characters",
                str(uuid4()),
            )
    request_id: str = _header_rid if _header_rid else str(uuid4())

    # --- Auth ---
    auth_result = check_agent_api_key()
    if auth_result.error is not None:
        return _inject_rid(auth_result.error, request_id)

    # --- Parse body ---
    request_result = load_json_object_request(required_fields=("action",))
    if request_result.error is not None:
        return _inject_rid(request_result.error, request_id)
    data = request_result.data
    assert data is not None
    assert auth_result.principal is not None

    # --- Step 2: Body request_id override (only when header was absent) ---
    if not _header_rid:
        body_rid = data.get("request_id")
        if body_rid is not None:
            if not isinstance(body_rid, str) or not body_rid.strip():
                return _make_rid_error(
                    400, "invalid_request_id",
                    "request_id must be a non-empty string",
                    request_id,
                )
            if len(body_rid) > _REQUEST_ID_MAX_LEN:
                return _make_rid_error(
                    400, "invalid_request_id",
                    "request_id must not exceed 128 characters",
                    request_id,
                )
            if not _REQUEST_ID_RE.match(body_rid):
                return _make_rid_error(
                    400, "invalid_request_id",
                    "request_id must contain only printable ASCII characters",
                    request_id,
                )
            request_id = body_rid.strip()

    # --- Agent authorization ---
    action_data = data["action"]
    authorization = require_agent_for_action(auth_result.principal, action_data)
    if authorization.error is not None:
        return _inject_rid(authorization.error, request_id)

    # --- Policy evaluation ---
    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return _make_rid_error(503, "policy_not_loaded", "Policy set is not loaded", request_id)
    policy_set = provider.get()
    policy_stats = PolicyEvaluationStats()

    try:
        action = Action.from_dict(action_data)
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            context=EvaluationContext(policy_stats=policy_stats),
        )
    # ActionValidationError and BlastRadiusError produce structured field-validation
    # messages that are safe for client exposure. If these types ever acquire rich
    # messages containing internal state, sanitize str(exc) here.
    except (ActionValidationError, BlastRadiusError) as exc:
        return _make_rid_error(400, "invalid_action", str(exc), request_id)
    except (RiskEngineError, PolicyValidationError, DecisionEngineError, EvaluationError):
        _log.exception("Decision engine failed")
        return _make_rid_error(500, "engine_error", "Decision engine failed", request_id)

    # --- Persistence ---
    svc: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is None:
        return _make_rid_error(503, "db_not_configured", "Database service is not available", request_id)
    try:
        # The complete EvaluationResult carries its own facts_source — the audit
        # record and the API response are derived from the same object.
        svc.persist_evaluation(
            action=action,
            evaluation=result,
            request_id=request_id,
        )
    except Exception as exc:
        _log.error(
            "voscus.decisions.persistence_error request_id=%s error=%s",
            request_id,
            exc,
            exc_info=True,
        )
        return _make_rid_error(500, "persistence_error", "Failed to persist decision record", request_id)

    response_body = result.to_dict()
    response_body["request_id"] = request_id
    return jsonify(response_body), 200
