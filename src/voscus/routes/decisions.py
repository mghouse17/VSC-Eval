"""Decision evaluation endpoint."""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, jsonify
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.db import DatabaseService
from voscus.engine.action_schema import ActionValidationError, build_action_from_agent_input
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.orchestrator import EvaluationContext, evaluate_action
from voscus.engine.policy_engine import PolicyEvaluationStats
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import (
    ENGINE_EVALUATION_ERRORS,
    apply_body_request_id,
    check_agent_api_key,
    error_response,
    inject_request_id,
    load_json_object_request,
    reject_unknown_top_level_fields,
    request_id_error,
    require_agent_for_action,
    resolve_header_request_id,
)

_log = logging.getLogger(__name__)

decisions_blueprint = Blueprint("decisions", __name__)

# Aliases retained so existing call sites / test patch targets are unaffected
# by the move of these helpers into routes/support.py.
_inject_rid = inject_request_id
_make_rid_error = request_id_error


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


@decisions_blueprint.post("/decisions")
# Sequential HTTP validation ladder; extracting helpers would split the
# request_id/auth invariants documented inline.
def create_decision():  # pylint: disable=too-many-return-statements,too-many-locals
    # --- Step 1: Extract/validate request_id from header BEFORE auth ---
    # This ensures every response — including auth failures — carries a stable request_id.
    request_id, header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error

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
    if not header_present:
        request_id, body_rid_error = apply_body_request_id(data, request_id)
        if body_rid_error is not None:
            return body_rid_error

    # --- Strict top-level schema: allowlist shared with /evaluate ---
    unknown_error = reject_unknown_top_level_fields(data, request_id)
    if unknown_error is not None:
        return unknown_error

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

    # Construction and evaluation use SEPARATE exception scopes: a
    # BlastRadiusError raised while building the Action (a caller-controlled
    # validation failure) must stay 400. A BlastRadiusError raised during
    # evaluate_action() (a runtime engine failure) is a server-side problem —
    # sharing one scope with the construction handler would misclassify it.
    try:
        action = build_action_from_agent_input(action_data)
    # ActionValidationError and BlastRadiusError produce structured field-validation
    # messages that are safe for client exposure. If these types ever acquire rich
    # messages containing internal state, sanitize str(exc) here.
    except (ActionValidationError, BlastRadiusError) as exc:
        return _make_rid_error(400, "invalid_action", str(exc), request_id)

    try:
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            context=EvaluationContext(policy_stats=policy_stats),
        )
    except ENGINE_EVALUATION_ERRORS as exc:
        # Metadata-only: the redaction guarantee covers logs, not just the
        # HTTP response. Never log the exception message or a traceback.
        _log.error(
            "voscus.decisions.engine_failure",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        return _make_rid_error(500, "engine_error", "Decision engine failed", request_id)

    # --- Persistence ---
    svc: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is None:
        return _make_rid_error(
            503, "db_not_configured", "Database service is not available", request_id
        )
    try:
        # The complete EvaluationResult carries its own facts_source — the audit
        # record and the API response are derived from the same object. The
        # server-assigned action_id/decision_id are returned to the caller so the
        # decision -> execution handoff is fully API-driven (no client DB access).
        action_id, decision_id, _escalation_id = svc.persist_evaluation(
            action=action,
            evaluation=result,
            request_id=request_id,
        )
    # Fail closed on ANY persistence failure: a 200 must guarantee durability.
    except Exception as exc:  # pylint: disable=broad-except
        _log.error(
            "voscus.decisions.persistence_error",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        return _make_rid_error(
            500, "persistence_error", "Failed to persist decision record", request_id
        )

    response_body = result.to_dict()
    response_body["action_id"] = action_id
    response_body["decision_id"] = decision_id
    response_body["request_id"] = request_id
    return jsonify(response_body), 200
