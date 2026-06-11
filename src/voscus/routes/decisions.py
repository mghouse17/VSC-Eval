"""Decision evaluation endpoint."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge

from voscus.engine.action_schema import ActionValidationError
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.orchestrator import EvaluationError, evaluate_action
from voscus.engine.policy_engine import PolicyValidationError
from voscus.engine.risk_engine import RiskEngineError

decisions_blueprint = Blueprint("decisions", __name__)


def _error_response(status_code: int, code: str, message: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status_code
    return response


def _check_api_key() -> tuple[str | None, object]:
    """Return (agent_id, None) on success or (None, error_response) on failure."""
    agent_keys: dict[str, str] = current_app.config.get("VOSCUS_AGENT_KEYS") or {}
    if not agent_keys:
        return None, _error_response(
            503, "api_keys_not_configured", "Agent API keys are not configured"
        )
    supplied = request.headers.get("X-Voscus-API-Key")
    if not supplied:
        return None, _error_response(401, "missing_api_key", "Missing X-Voscus-API-Key header")
    agent_id = agent_keys.get(supplied)
    if agent_id is None:
        return None, _error_response(403, "invalid_api_key", "Invalid API key")
    return agent_id, None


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

    missing = [key for key in ("action",) if key not in data]
    if missing:
        message = f"Missing required request field(s): {', '.join(missing)}"
        return None, _error_response(400, "invalid_request", message)

    return data, None


@decisions_blueprint.post("/decisions")
def create_decision():
    agent_id, auth_error = _check_api_key()
    if auth_error is not None:
        return auth_error

    data, request_error = _load_request_data()
    if request_error is not None:
        return request_error

    action_data = data["action"]
    if isinstance(action_data, dict):
        action_agent_id = action_data.get("agent_id")
        if action_agent_id != agent_id:
            return _error_response(
                403, "agent_id_mismatch", "API key does not match action agent_id"
            )

    policy_set = current_app.config.get("VOSCUS_POLICY_SET")
    if policy_set is None:
        return _error_response(503, "policy_not_loaded", "Policy set is not loaded")

    try:
        result = evaluate_action(
            action=action_data,
            policy_set=policy_set,
        )
    except (
        ActionValidationError,
        BlastRadiusError,
        DecisionEngineError,
        EvaluationError,
        PolicyValidationError,
        RiskEngineError,
    ) as exc:
        return _error_response(400, "validation_error", str(exc))

    return jsonify(result.to_dict())
