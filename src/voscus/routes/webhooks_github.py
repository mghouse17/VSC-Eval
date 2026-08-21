"""Verified GitHub webhook ingress.

POST /webhooks/github authenticates a GitHub webhook via its X-Hub-Signature-256
HMAC over the exact raw request bytes, normalizes the verified event into a
canonical Action plus a trusted ConnectorObservation, evaluates it through the
engine with facts_source="connector_observed", and persists a durable, audited
decision. This is the only ingress that produces connector-observed decisions —
POST /decisions and POST /evaluate operate on unverified agent self-report.

Authentication is the signature alone (no agent API key). Fail-closed: nothing
is persisted unless verification and evaluation both succeed, and the webhook
secret being unset makes the endpoint unavailable (503), never open.

Idempotency: GitHub delivers at-least-once. The connector derives a deterministic
Action id from the delivery id, so a retried delivery collides on the actions
primary key; that conflict is caught and returned as 200 "duplicate" with no
duplicate record. A richer replay-window (body_fingerprint + receipt time + a
bounded per-configuration dedup window — the verifier already exposes
body_fingerprint) is a Phase 1 follow-up.
"""

from __future__ import annotations

import logging
import sqlite3
from uuid import uuid4

from flask import Blueprint, current_app, g, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.connectors.github import (
    GitHubConnector,
    GitHubSignatureVerificationError,
    GitHubWebhookVerifier,
    InvalidGitHubEventError,
    UnsupportedGitHubEventError,
)
from voscus.db import DatabaseService
from voscus.domain_model.enums import ActionOrigin
from voscus.engine.errors import ENGINE_EVALUATION_ERRORS
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import inject_request_id, request_id_error

_log = logging.getLogger(__name__)

webhooks_github_blueprint = Blueprint("webhooks_github", __name__)


def _ok(body: dict, request_id: str):
    body["request_id"] = request_id
    return jsonify(body), 200


@webhooks_github_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    request_id = getattr(g, "voscus_request_id", None) or str(uuid4())
    g.voscus_request_id = request_id
    return inject_request_id(
        request_id_error(413, "payload_too_large", "Request payload is too large", request_id),
        request_id,
    )


@webhooks_github_blueprint.post("/webhooks/github")
# Sequential ingress ladder mirroring /decisions; the branches are the documented
# error contract for a webhook and do not factor cleanly into helpers.
def receive_github_webhook():  # pylint: disable=too-many-return-statements,too-many-locals
    # Webhooks do not carry X-Request-ID; mint one so every response is traceable.
    request_id = str(uuid4())
    g.voscus_request_id = request_id

    verifier: GitHubWebhookVerifier | None = current_app.config.get(
        "VOSCUS_GITHUB_WEBHOOK_VERIFIER"
    )
    if verifier is None:
        return request_id_error(
            503, "webhook_not_configured", "GitHub webhook verification is not configured",
            request_id,
        )

    # Raw bytes: the signature is computed over the exact body. get_data() raises
    # RequestEntityTooLarge (handled above) when the body exceeds MAX_CONTENT_LENGTH.
    raw_body = request.get_data()
    signature = request.headers.get("X-Hub-Signature-256")
    event_type = request.headers.get("X-GitHub-Event")
    delivery_id = request.headers.get("X-GitHub-Delivery")

    try:
        event = verifier.verify(
            raw_body=raw_body,
            signature_header=signature,
            event_type=event_type,
            delivery_id=delivery_id,
        )
    except GitHubSignatureVerificationError:
        return request_id_error(
            401, "invalid_signature", "GitHub webhook signature verification failed", request_id
        )
    except InvalidGitHubEventError:
        return request_id_error(
            400, "invalid_webhook", "The GitHub webhook payload is invalid", request_id
        )

    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return request_id_error(503, "policy_not_loaded", "Policy is not loaded", request_id)
    policy_set = provider.get()
    if policy_set is None:
        return request_id_error(503, "policy_not_loaded", "Policy is not loaded", request_id)

    svc: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is None:
        return request_id_error(
            503, "db_not_configured", "Database service is not available", request_id
        )

    connector: GitHubConnector = current_app.config.get(
        "VOSCUS_GITHUB_CONNECTOR"
    ) or GitHubConnector()

    # Normalize ONCE: the single Action produced here flows through both
    # evaluation and persistence (never a re-normalized parallel copy).
    try:
        action, observation = connector.normalize_event(
            event.event_type, event.payload, delivery_id=event.delivery_id
        )
    except UnsupportedGitHubEventError:
        # A verified but unsupported event type is acknowledged and skipped —
        # GitHub sends many event types; a 4xx would cause needless retries.
        return _ok({"status": "ignored"}, request_id)
    except InvalidGitHubEventError:
        return request_id_error(
            400, "invalid_webhook", "The GitHub webhook payload is invalid", request_id
        )

    g.voscus_action_id = str(action.id)
    g.voscus_action_type = action.action_type

    try:
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            observation=observation,
            facts_source=CONNECTOR_OBSERVED,
        )
    except ENGINE_EVALUATION_ERRORS as exc:
        _log.error(
            "voscus.webhooks.github.engine_failure",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        return request_id_error(
            500, "evaluation_error", "The event could not be evaluated", request_id
        )

    try:
        action_id, _decision_id, _escalation_id = svc.persist_evaluation(
            action, evaluation=result, request_id=request_id,
            # A verified provider webhook: the connector observed this, no
            # agent asked for it.
            initiated_by=ActionOrigin.CONNECTOR.value,
        )
    except sqlite3.IntegrityError:
        # Idempotent retry: the delivery's deterministic action_id is already
        # persisted; persist_evaluation's transaction rolled back cleanly.
        _log.info(
            "voscus.webhooks.github.duplicate_delivery",
            extra={"request_id": request_id, "action_id": str(action.id)},
        )
        return _ok({"status": "duplicate", "action_id": str(action.id)}, request_id)
    # Fail closed on any other persistence failure: a 200 must guarantee durability.
    except Exception as exc:  # pylint: disable=broad-except
        _log.error(
            "voscus.webhooks.github.persistence_error",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        return request_id_error(
            500, "persistence_error", "Failed to persist decision record", request_id
        )

    _log.info(
        "voscus.webhooks.github.processed",
        extra={
            "request_id": request_id,
            "action_id": action_id,
            "decision": result.decision_result.decision.value,
            "facts_source": result.facts_source,
        },
    )
    return _ok(
        {
            "status": "processed",
            "decision": result.decision_result.decision.value,
            "action_id": action_id,
            "facts_source": result.facts_source,
        },
        request_id,
    )
