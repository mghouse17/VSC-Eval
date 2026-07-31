"""Application factory for Voscus Core."""

import atexit
from pathlib import Path
from uuid import uuid4

from flask import Flask, g
from werkzeug.exceptions import HTTPException

from voscus.config import Config
from voscus.connectors.github import GitHubConnector, GitHubWebhookVerifier
from voscus.db import DatabaseService, connect_db, initialize_db
from voscus.db.execution_service import ExecutionService
from voscus.policy_provider import PolicyProvider
from voscus.routes.admin import admin_blueprint
from voscus.routes.approvals import approvals_blueprint
from voscus.routes.decisions import decisions_blueprint
from voscus.routes.evaluate import evaluate_blueprint, register_completion_logger
from voscus.routes.executions import executions_blueprint
from voscus.routes.health import health_blueprint
from voscus.routes.support import error_response, inject_request_id
from voscus.routes.webhooks_github import webhooks_github_blueprint


def create_app(config_object: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)

    workers = app.config.get("VOSCUS_WORKERS", 1)
    if workers < 1:
        raise RuntimeError(
            f"VOSCUS_WORKERS must be at least 1. Got VOSCUS_WORKERS={workers}."
        )
    if workers > 1:
        raise RuntimeError(
            f"Voscus Phase 0 requires single-worker deployment (VOSCUS_WORKERS=1). "
            f"Policy reload state is process-local and multi-worker is unsupported "
            f"until policy state is centralized. Got VOSCUS_WORKERS={workers}."
        )

    # Phase 0: one connection per process.
    # Future: move to connection-per-request or a small connection factory
    # before enabling multi-worker deployments.
    db_path = app.config["VOSCUS_DB_PATH"]
    if str(db_path) != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    db_conn = connect_db(db_path)
    initialize_db(db_conn)
    # Opt-in approval TTL: escalations created through this service are stamped with
    # expires_at only when VOSCUS_APPROVAL_TTL_SECONDS is set (else unchanged).
    svc = DatabaseService(
        db_conn, approval_ttl_seconds=app.config.get("VOSCUS_APPROVAL_TTL_SECONDS")
    )
    app.config["VOSCUS_DB_SERVICE"] = svc
    # ExecutionService shares the single process connection (Phase 0 single-worker).
    # It is the sole owner of execution-state transitions; the executions routes
    # wrap it and never mutate execution state directly.
    app.config["VOSCUS_EXECUTION_SERVICE"] = ExecutionService(db_conn)
    atexit.register(svc.close)  # close() is idempotent; safe for reloader

    provider = PolicyProvider.from_file(app.config["VOSCUS_POLICY_PATH"])
    app.config["VOSCUS_POLICY_PROVIDER"] = provider

    # GitHub webhook ingress: the verifier is built at the composition root from
    # the configured secret. An unset (or blank) secret leaves it None, which
    # makes POST /webhooks/github return 503 — the feature is unavailable, never
    # open. The connector is stateless normalization/evaluation (token reserved
    # for future API enrichment).
    webhook_secret = app.config.get("VOSCUS_GITHUB_WEBHOOK_SECRET")
    app.config["VOSCUS_GITHUB_WEBHOOK_VERIFIER"] = (
        GitHubWebhookVerifier(webhook_secret)
        if webhook_secret and webhook_secret.strip()
        else None
    )
    app.config["VOSCUS_GITHUB_CONNECTOR"] = GitHubConnector.from_env()

    app.register_blueprint(health_blueprint)
    app.register_blueprint(decisions_blueprint)
    app.register_blueprint(admin_blueprint)
    app.register_blueprint(approvals_blueprint)
    app.register_blueprint(evaluate_blueprint)
    app.register_blueprint(executions_blueprint)
    app.register_blueprint(webhooks_github_blueprint)
    register_completion_logger(app)

    @app.errorhandler(Exception)
    def handle_unexpected_error(exc: Exception):
        # Global redaction guarantee: intercepts BEFORE Flask's default
        # exception logging, so an unexpected error's message and traceback
        # never reach Voscus-owned application logs or the HTTP response —
        # only the exception class does. HTTPException instances (404, 405,
        # 413, etc.) keep their own standard semantics and are not converted.
        if isinstance(exc, HTTPException):
            return exc
        request_id = getattr(g, "voscus_request_id", None) or str(uuid4())
        g.voscus_request_id = request_id
        g.voscus_error_code = "internal_error"
        app.logger.error(
            "voscus.internal_error",
            extra={"request_id": request_id, "exception_type": type(exc).__name__},
        )
        response = error_response(500, "internal_error", "An internal error occurred")
        return inject_request_id(response, request_id)

    return app
