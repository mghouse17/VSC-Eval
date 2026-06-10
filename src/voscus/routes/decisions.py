"""Decision evaluation endpoint."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge

from voscus.engine.action_schema import ActionValidationError
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.orchestrator import EvaluationError, evaluate_action
from voscus.engine.policy_engine import PolicyValidationError
from voscus.engine.risk_score import RiskScoreValidationError

decisions_blueprint = Blueprint("decisions", __name__)


def _error_response(status_code: int, code: str, message: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status_code
    return response


def _authorize_request():
    expected = current_app.config.get("VOSCUS_API_KEY")
    if not expected:
        return _error_response(503, "api_key_not_configured", "Decision API key is not configured")
    supplied = request.headers.get("X-Voscus-API-Key")
    if not supplied:
        return _error_response(401, "missing_api_key", "Missing X-Voscus-API-Key header")
    if supplied != expected:
        return _error_response(403, "invalid_api_key", "Invalid API key")
    return None


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return _error_response(413, "payload_too_large", "Request payload is too large")


def _load_request_data():
    try:
        data = request.get_json(force=False, silent=False)
    except BadRequest:
        return None, _error_response(400, "invalid_json", "Request body must be valid JSON")

    if not isinstance(data, dict):
        return None, _error_response(
            400, "invalid_request", "Request body must be a JSON object"
        )

    missing = [key for key in ("action", "risk_score", "blast_radius") if key not in data]
    if missing:
        message = f"Missing required request field(s): {', '.join(missing)}"
        return None, _error_response(400, "invalid_request", message)

    return data, None


@decisions_blueprint.post("/decisions")
def create_decision():
    auth_error = _authorize_request()
    if auth_error is not None:
        return auth_error

    data, request_error = _load_request_data()
    if request_error is not None:
        return request_error

    policy_set = current_app.config.get("VOSCUS_POLICY_SET")
    if policy_set is None:
        return _error_response(503, "policy_not_loaded", "Policy set is not loaded")

    try:
        result = evaluate_action(
            action=data["action"],
            policy_set=policy_set,
            risk_score=data["risk_score"],
            blast_radius=data["blast_radius"],
        )
    except (
        ActionValidationError,
        DecisionEngineError,
        EvaluationError,
        PolicyValidationError,
        RiskScoreValidationError,
    ) as exc:
        return _error_response(400, "validation_error", str(exc))

    return jsonify(result.to_dict())
