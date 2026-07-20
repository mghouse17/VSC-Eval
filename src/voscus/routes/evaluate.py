"""Preview evaluation endpoint.

POST /evaluate performs in-process, unverified preview evaluation of a
caller-supplied Action. It does not authenticate connector facts: the engine
always runs with observation=None and facts_source="unverified_input". The
normalized Action remains low-trust input and still affects structural
safeguards (action-type escalation floors) and policy evaluation. Results are
not persisted — authenticated, audited decisions use POST /decisions;
authenticated GitHub webhook evaluation uses the verified webhook ingestion
path (voscus.connectors.github).
"""

from __future__ import annotations

import logging
from uuid import uuid4

from flask import Blueprint, Flask, current_app, g, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.engine.action_schema import ActionValidationError, build_action_from_agent_input
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import PolicyValidationError
from voscus.engine.provenance import UNVERIFIED_INPUT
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

evaluate_blueprint = Blueprint("evaluate", __name__)

# The strict top-level request allowlist ({action, request_id}) lives in
# routes/support.reject_unknown_top_level_fields — shared with POST /decisions so
# both authenticated evaluation endpoints enforce one identical contract. Any
# other top-level field (facts_source, observation, decision, risk_scores, ...)
# is rejected with a generic message that never echoes the field name.

_GENERIC_INVALID_ACTION_MESSAGE = "The action payload is invalid"
_GENERIC_ENGINE_FAILURE_MESSAGE = "The action could not be evaluated"


def _reject(status: int, code: str, message: str, request_id: str):
    """Build a stable, rid-stamped error response and stash completion metadata."""
    g.voscus_request_id = request_id
    g.voscus_error_code = code
    return request_id_error(status, code, message, request_id)


def _finish_error(response, request_id: str | None):
    """Wrap an error response with completion-log metadata.

    request_id=<value>: response was built by a shared helper via bare
      error_response() (not yet stamped) — inject it now.
    request_id=None: response was already stamped by request_id_error()
      (the invalid X-Request-ID / body request_id paths) — extract the id
      from the body for logging instead of re-injecting.
    """
    if request_id is not None:
        response = inject_request_id(response, request_id)
    body = response.get_json(silent=True) or {}
    g.voscus_request_id = request_id if request_id is not None else body.get("request_id")
    g.voscus_error_code = (body.get("error") or {}).get("code")
    return response


@evaluate_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    # The documented error contract requires request_id on every response,
    # including body-size failures. Reuse the view's Step-1 stash when it got
    # that far (the id is resolved before the body is ever read); otherwise
    # fall back to resolving the header directly — it is always readable
    # regardless of the body size limit — or mint a fresh id as a last resort.
    request_id = getattr(g, "voscus_request_id", None)
    if request_id is None:
        resolved_id, _present, header_error = resolve_header_request_id()
        request_id = resolved_id if header_error is None else str(uuid4())
    g.voscus_request_id = request_id
    g.voscus_error_code = "payload_too_large"
    response = error_response(413, "payload_too_large", "Request payload is too large")
    return inject_request_id(response, request_id)


@evaluate_blueprint.post("/evaluate")
# Sequential HTTP validation ladder mirroring /decisions.
def evaluate_preview():  # pylint: disable=too-many-return-statements,too-many-locals
    # --- Step 1: request_id (before auth — every response carries one) ---
    request_id, header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return _finish_error(rid_error, None)
    g.voscus_request_id = request_id

    # --- Auth ---
    auth_result = check_agent_api_key()
    if auth_result.error is not None:
        return _finish_error(auth_result.error, request_id)

    # --- Parse body ---
    request_result = load_json_object_request(required_fields=("action",))
    if request_result.error is not None:
        return _finish_error(request_result.error, request_id)
    data = request_result.data
    assert data is not None
    assert auth_result.principal is not None

    # --- Step 2: body request_id override (only when header was absent) ---
    if not header_present:
        request_id, body_rid_error = apply_body_request_id(data, request_id)
        if body_rid_error is not None:
            return _finish_error(body_rid_error, None)
        g.voscus_request_id = request_id

    # --- Strict top-level schema: allowlist shared with /decisions ---
    unknown_error = reject_unknown_top_level_fields(data, request_id)
    if unknown_error is not None:
        return _finish_error(unknown_error, None)

    # --- Construct the canonical Action FIRST (server owns action.id) ---
    # Parsing precedes authorization so a malformed action is always 400,
    # never a misleading 403. /evaluate never echoes str(exc): a generic
    # message means a future validation message change can never leak a
    # submitted value through this endpoint. The server assigns action.id —
    # any agent-supplied id is ignored (build_action_from_agent_input).
    action_data = data["action"]
    try:
        action = build_action_from_agent_input(action_data)
    except (ActionValidationError, BlastRadiusError):
        return _reject(400, "invalid_action", _GENERIC_INVALID_ACTION_MESSAGE, request_id)

    g.voscus_action_id = str(action.id)
    g.voscus_action_type = action.action_type

    # --- Authorize against the CANONICAL Action ---
    # Invariant: authentication, authorization, evaluation, logging, and
    # serialization all operate on the same canonical object — the raw
    # caller dict is never reconsulted after the Action is built.
    authorization = require_agent_for_action(auth_result.principal, action)
    if authorization.error is not None:
        return _finish_error(authorization.error, request_id)

    # --- Policy retrieval — controlled; loading failures never reach the client ---
    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return _reject(503, "policy_not_loaded", "Policy is not loaded", request_id)
    try:
        policy_set = provider.get()
    except PolicyValidationError as exc:
        _log.error(
            "voscus.evaluate.policy_failure",
            extra={"request_id": request_id, "exception_type": type(exc).__name__},
        )
        return _reject(500, "evaluation_error", _GENERIC_ENGINE_FAILURE_MESSAGE, request_id)
    if policy_set is None:
        return _reject(503, "policy_not_loaded", "Policy is not loaded", request_id)

    # --- Evaluate — preview trust boundary, explicit ---
    # /evaluate performs preview evaluation of caller-supplied actions. It
    # does not authenticate connector facts: observation is always None and
    # facts_source is always UNVERIFIED_INPUT.
    try:
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            observation=None,
            facts_source=UNVERIFIED_INPUT,
        )
    except ENGINE_EVALUATION_ERRORS as exc:
        # Metadata-only: neither the response nor Voscus-owned application
        # logs record the exception message or a traceback.
        _log.error(
            "voscus.evaluate.engine_failure",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        return _reject(500, "evaluation_error", _GENERIC_ENGINE_FAILURE_MESSAGE, request_id)

    g.voscus_decision = result.decision_result.decision.value
    g.voscus_policy_version = result.decision_result.policy_version
    g.voscus_facts_source = result.facts_source

    # --- Respond — no persistence: /evaluate is preview-only ---
    body = result.to_dict()
    body["request_id"] = request_id
    return jsonify(body), 200


def register_completion_logger(app: Flask) -> None:
    """Register an APP-LEVEL completion log for every /evaluate response.

    Registered at the app level (not as a blueprint after_request) because
    routing failures — e.g. 405 Method Not Allowed for GET /evaluate — can be
    resolved before Flask associates the request with a specific blueprint,
    in which case blueprint-scoped after_request hooks never run. An
    app-level hook filtered on request.path covers every response for this
    endpoint, including routing errors and the global unexpected-error
    handler. Never logs request/response bodies, action payloads, or
    credentials.
    """

    @app.after_request
    def _log_evaluate_completion(response):
        if request.path != "/evaluate":
            return response
        _log.info(
            "voscus.evaluate.request_completed",
            extra={
                "request_id": getattr(g, "voscus_request_id", None),
                "route": "/evaluate",
                "method": request.method,
                "status_code": response.status_code,
                "action_id": getattr(g, "voscus_action_id", None),
                "action_type": getattr(g, "voscus_action_type", None),
                "decision": getattr(g, "voscus_decision", None),
                "policy_version": getattr(g, "voscus_policy_version", None),
                "facts_source": getattr(g, "voscus_facts_source", None),
                "error_code": getattr(g, "voscus_error_code", None),
            },
        )
        return response
