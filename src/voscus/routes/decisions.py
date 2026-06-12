"""Decision evaluation endpoint."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.engine.action_schema import ActionValidationError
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

decisions_blueprint = Blueprint("decisions", __name__)


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


@decisions_blueprint.post("/decisions")
def create_decision():
    auth_result = check_agent_api_key()
    if auth_result.error is not None:
        return auth_result.error

    request_result = load_json_object_request(required_fields=("action",))
    if request_result.error is not None:
        return request_result.error
    data = request_result.data
    assert data is not None
    assert auth_result.principal is not None

    action_data = data["action"]
    authorization = require_agent_for_action(auth_result.principal, action_data)
    if authorization.error is not None:
        return authorization.error

    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return error_response(503, "policy_not_loaded", "Policy set is not loaded")
    policy_set = provider.get()
    policy_stats = PolicyEvaluationStats()

    try:
        result = evaluate_action(
            action=action_data,
            policy_set=policy_set,
            context=EvaluationContext(policy_stats=policy_stats),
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

    current_app.config["VOSCUS_LAST_POLICY_EVALUATION_STATS"] = policy_stats
    return jsonify(result.to_dict())
