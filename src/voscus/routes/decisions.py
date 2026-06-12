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
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import check_agent_api_key, error_response

decisions_blueprint = Blueprint("decisions", __name__)


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


def _load_request_data():
    try:
        data = request.get_json(force=False, silent=False)
    except BadRequest:
        return None, error_response(400, "invalid_json", "Request body must be valid JSON")

    if not isinstance(data, dict):
        return None, error_response(
            400, "invalid_request", "Request body must be a JSON object"
        )

    missing = [key for key in ("action",) if key not in data]
    if missing:
        message = f"Missing required request field(s): {', '.join(missing)}"
        return None, error_response(400, "invalid_request", message)

    return data, None


@decisions_blueprint.post("/decisions")
def create_decision():
    agent_id, auth_error = check_agent_api_key()
    if auth_error is not None:
        return auth_error

    data, request_error = _load_request_data()
    if request_error is not None:
        return request_error

    action_data = data["action"]
    if isinstance(action_data, dict):
        action_agent_id = action_data.get("agent_id")
        if action_agent_id != agent_id:
            return error_response(
                403, "agent_id_mismatch", "API key does not match action agent_id"
            )

    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    policy_set = (
        provider.get() if provider is not None else current_app.config.get("VOSCUS_POLICY_SET")
    )
    if policy_set is None:
        return error_response(503, "policy_not_loaded", "Policy set is not loaded")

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
        return error_response(400, "validation_error", str(exc))

    return jsonify(result.to_dict())
