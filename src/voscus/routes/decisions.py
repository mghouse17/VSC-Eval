"""Decision evaluation endpoint."""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, jsonify
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.db import DatabaseService
from voscus.engine.action_schema import Action, ActionValidationError
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.observation_seam import derive_connector_observation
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


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


@decisions_blueprint.post("/decisions")
def create_decision():  # pylint: disable=too-many-return-statements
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
        action = Action.from_dict(action_data)
        observation = derive_connector_observation(action)  # Phase 0: always None
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            context=EvaluationContext(policy_stats=policy_stats),
            observation=observation,
        )
    except (ActionValidationError, BlastRadiusError) as exc:
        return error_response(400, "invalid_action", str(exc))
    except (RiskEngineError, PolicyValidationError, DecisionEngineError, EvaluationError):
        _log.exception("Decision engine failed")
        return error_response(500, "engine_error", "Decision engine failed")

    svc: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is None:
        return error_response(503, "db_not_configured", "Database service is not available")
    try:
        svc.persist_evaluation(
            action=action,
            decision_result=result.decision_result,
            blast_radius=result.blast_radius,
            explanation=result.explanation,
            facts_source=result.facts_source,
        )
    except Exception as exc:
        _log.error("voscus.decisions.persistence_error error=%s", exc)
        return error_response(500, "persistence_error", "Failed to persist decision record")

    return jsonify(result.to_dict())
