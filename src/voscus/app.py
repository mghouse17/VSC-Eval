"""Application factory for Voscus Core."""

import atexit
from pathlib import Path, PurePosixPath
from uuid import uuid4

from flask import Flask, g
from werkzeug.exceptions import HTTPException

from voscus.config import Config, is_sha256_credential_verifier
from voscus.connectors.github import GitHubConnector, GitHubWebhookVerifier
from voscus.db import DatabaseService, connect_db, initialize_db
from voscus.db.execution_service import ExecutionService
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.recovery import GitHubEvidenceVerifier
from voscus.github_gateway.service import GitHubGateway
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import CapabilityUnavailableError as FilesUnavailable
from voscus.guarded_files.service import GuardedFilesystem
from voscus.guarded_git.config import GuardedGitConfig
from voscus.guarded_git.errors import CapabilityUnavailableError as GitUnavailable
from voscus.guarded_git.service import GuardedGit
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import CapabilityUnavailableError as ShellUnavailable
from voscus.guarded_shell.service import GuardedShell
from voscus.policy_provider import PolicyProvider
from voscus.routes.admin import admin_blueprint
from voscus.routes.approvals import approvals_blueprint
from voscus.routes.decisions import decisions_blueprint
from voscus.routes.evaluate import evaluate_blueprint, register_completion_logger
from voscus.routes.executions import executions_blueprint
from voscus.routes.health import health_blueprint
from voscus.routes.github_gateway import github_gateway_blueprint
from voscus.routes.guarded_operations import (
    guarded_filesystem_blueprint,
    guarded_git_blueprint,
    guarded_shell_blueprint,
)
from voscus.routes.lifecycle import lifecycle_blueprint
from voscus.routes.projects import projects_blueprint
from voscus.routes.recovery import recovery_blueprint
from voscus.routes.support import error_response, inject_request_id
from voscus.routes.webhooks_github import webhooks_github_blueprint
from voscus.transport import HttpxTransport

_SERVICE_ROLES = frozenset({
    "all", "workspace_executor", "provider_gateway", "git_transport_executor",
})


def _service_role(app: Flask) -> str:
    role = str(app.config.get("VOSCUS_SERVICE_ROLE", "all")).strip().lower()
    if role not in _SERVICE_ROLES:
        raise RuntimeError("VOSCUS_SERVICE_ROLE is invalid")
    workspace = bool(app.config.get("VOSCUS_WORKSPACE_ROOT"))
    provider_credential = bool(app.config.get("VOSCUS_GITHUB_TOKEN"))
    if role in {"workspace_executor", "git_transport_executor"} and provider_credential:
        raise RuntimeError(f"{role} must not receive GitHub API credentials")
    if role == "provider_gateway" and workspace:
        raise RuntimeError("provider_gateway must not receive a workspace")
    if role == "git_transport_executor" and not workspace:
        raise RuntimeError("git_transport_executor requires a workspace")
    if role != "all":
        if app.config.get("VOSCUS_ADMIN_KEY"):
            raise RuntimeError("split service roles must not receive a reusable admin key")
        for setting in ("VOSCUS_AGENT_KEYS", "VOSCUS_OPERATOR_KEYS"):
            configured = app.config.get(setting) or {}
            if any(not is_sha256_credential_verifier(key) for key in configured):
                raise RuntimeError(
                    f"split service roles require SHA-256 verifiers in {setting}"
                )
    return role


# --- Phase 1 enforcement ------------------------------------------------------
# The supported deployment, stated as data. See docs/phase1-enforcement-contract.md
# and docker-compose.containment.yml, from which these tables are derived.
#
# Validation is PER ROLE, against required and forbidden sets. A global "every
# secret present must be file-backed" rule would happily accept a correctly
# file-backed GitHub token held by the workspace executor -- which is precisely
# the credential separation this deployment exists to create.
_PHASE1_REQUIRED_SECRETS: dict[str, frozenset[str]] = {
    "workspace_executor": frozenset({
        "VOSCUS_AGENT_KEYS", "VOSCUS_OPERATOR_KEYS", "VOSCUS_SHELL_HMAC_KEY",
    }),
    "provider_gateway": frozenset({
        "VOSCUS_AGENT_KEYS", "VOSCUS_OPERATOR_KEYS", "VOSCUS_GITHUB_TOKEN",
    }),
    "git_transport_executor": frozenset({"VOSCUS_AGENT_KEYS"}),
}

_PHASE1_FORBIDDEN_SECRETS: dict[str, frozenset[str]] = {
    "workspace_executor": frozenset({"VOSCUS_GITHUB_TOKEN", "VOSCUS_ADMIN_KEY"}),
    "provider_gateway": frozenset({"VOSCUS_SHELL_HMAC_KEY", "VOSCUS_ADMIN_KEY"}),
    "git_transport_executor": frozenset({
        "VOSCUS_GITHUB_TOKEN", "VOSCUS_SHELL_HMAC_KEY", "VOSCUS_OPERATOR_KEYS",
        "VOSCUS_ADMIN_KEY",
    }),
}

# The Git HTTPS token is checked differently because it is handled differently:
# config.py never loads its VALUE, only the path to its Docker secret, so the
# token never enters this process at all. There is consequently no provenance
# entry to inspect, and inventing one would mean describing a record that does
# not exist. What can be required is that the path is configured and absolute,
# which is what makes the credential file-backed by construction.
_PHASE1_REQUIRED_SECRET_FILES: dict[str, frozenset[str]] = {
    "workspace_executor": frozenset(),
    "provider_gateway": frozenset(),
    "git_transport_executor": frozenset({"VOSCUS_GIT_HTTPS_TOKEN_FILE"}),
}


def _configured_secret(app: Flask, setting: str) -> bool:
    """Whether a secret setting holds anything at all.

    Credential settings are heterogeneous: VOSCUS_AGENT_KEYS and
    VOSCUS_OPERATOR_KEYS are parsed dicts while the rest are strings. Both empty
    forms are falsy, so one predicate covers them.
    """
    return bool(app.config.get(setting))


def _enforce_phase1(app: Flask, role: str) -> None:
    """Refuse to start anything that is not the supported Phase 1 deployment.

    Opt-in through ``VOSCUS_PHASE1_ENFORCEMENT``. Ordinary development leaves it
    off and is nonconforming by definition, rather than production-safe by
    default.

    ``_service_role`` has already rejected invalid roles, reusable admin keys on
    split roles, and non-SHA-256 verifiers; those refusals are not repeated here.
    What this adds is the part a monolith cannot satisfy: one role per process,
    every credential file-backed, and each role holding its own secrets and no
    one else's.
    """
    if role == "all":
        raise RuntimeError(
            "VOSCUS_PHASE1_ENFORCEMENT requires a split VOSCUS_SERVICE_ROLE; "
            "role=all is the development monolith"
        )

    provenance = app.config.get("VOSCUS_SECRET_PROVENANCE") or {}

    # A secret read from the process environment is visible in `docker inspect`,
    # in the deployer's shell history, and to anything that can read /proc. The
    # supported deployment supplies every one of them through a secret file.
    env_backed = sorted(
        setting for setting, origin in provenance.items() if origin != "file"
    )
    if env_backed:
        raise RuntimeError(
            "VOSCUS_PHASE1_ENFORCEMENT requires file-backed secrets; these were "
            f"supplied through the environment: {', '.join(env_backed)}"
        )

    for setting in sorted(_PHASE1_REQUIRED_SECRETS[role]):
        if not _configured_secret(app, setting):
            raise RuntimeError(f"{role} requires {setting} under Phase 1 enforcement")
        # Absent provenance is a FAILURE, not an absence. A value that reached
        # the configuration without passing through the loader has an origin
        # nothing here can vouch for, and "unknown" must not read as "fine".
        if provenance.get(setting) != "file":
            raise RuntimeError(
                f"{role} requires file-backed provenance for {setting} under "
                "Phase 1 enforcement"
            )

    for setting in sorted(_PHASE1_FORBIDDEN_SECRETS[role]):
        if _configured_secret(app, setting):
            raise RuntimeError(
                f"{role} must not hold {setting} under Phase 1 enforcement"
            )

    for setting in sorted(_PHASE1_REQUIRED_SECRET_FILES[role]):
        configured = app.config.get(setting)
        if not configured:
            raise RuntimeError(f"{role} requires {setting} under Phase 1 enforcement")
        # PurePosixPath, not Path: the supported deployment is a Linux
        # container, and `Path.is_absolute()` is evaluated against the HOST
        # flavour -- so on Windows a perfectly good /run/secrets/... path would
        # read as relative and this check would refuse a conforming deployment.
        if not PurePosixPath(str(configured)).is_absolute():
            raise RuntimeError(f"{setting} must be an absolute path")


def create_app(  # pylint: disable=too-many-statements,too-many-branches
    config_object: type[Config] = Config,
) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    service_role = _service_role(app)
    if app.config.get("VOSCUS_PHASE1_ENFORCEMENT"):
        _enforce_phase1(app, service_role)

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
    app.config["VOSCUS_LIFECYCLE_SERVICE"] = SessionRunLifecycleService(db_conn)
    atexit.register(svc.close)  # close() is idempotent; safe for reloader

    provider = PolicyProvider.from_file(app.config["VOSCUS_POLICY_PATH"])
    app.config["VOSCUS_POLICY_PROVIDER"] = provider

    # Remote workspace executors are opt-in and server-composed. Callers can
    # choose only typed operation intent; roots, policies, executables, remotes,
    # credentials, and the shared database connection remain server-owned.
    if service_role in {"all", "workspace_executor"} and app.config.get(
        "VOSCUS_WORKSPACE_ROOT"
    ):
        if app.config.get("VOSCUS_GUARDED_FILESYSTEM") is None:
            try:
                app.config["VOSCUS_GUARDED_FILESYSTEM"] = GuardedFilesystem(
                    db_conn, config=GuardedFilesystemConfig.from_config(config_object)
                )
            except FilesUnavailable:
                app.config["VOSCUS_GUARDED_FILESYSTEM"] = None
        if app.config.get("VOSCUS_GUARDED_SHELL") is None:
            try:
                app.config["VOSCUS_GUARDED_SHELL"] = GuardedShell(
                    db_conn, config=GuardedShellConfig.from_config(config_object)
                )
            except ShellUnavailable:
                app.config["VOSCUS_GUARDED_SHELL"] = None
    if service_role in {"all", "git_transport_executor"} and app.config.get(
        "VOSCUS_WORKSPACE_ROOT"
    ) and app.config.get("VOSCUS_GUARDED_GIT") is None:
        try:
            app.config["VOSCUS_GUARDED_GIT"] = GuardedGit(
                db_conn, config=GuardedGitConfig.from_config(config_object)
            )
        except GitUnavailable:
            app.config["VOSCUS_GUARDED_GIT"] = None

    # GitHub webhook ingress: the verifier is built at the composition root from
    # the configured secret. An unset (or blank) secret leaves it None, which
    # makes POST /webhooks/github return 503 — the feature is unavailable, never
    # open. The connector is stateless normalization/evaluation (token reserved
    # for future API enrichment).
    webhook_secret = app.config.get("VOSCUS_GITHUB_WEBHOOK_SECRET")
    app.config["VOSCUS_GITHUB_WEBHOOK_VERIFIER"] = (
        GitHubWebhookVerifier(webhook_secret)
        if service_role in {"all", "provider_gateway"}
        and webhook_secret
        and webhook_secret.strip()
        else None
    )
    app.config["VOSCUS_GITHUB_CONNECTOR"] = GitHubConnector.from_env()

    # Recovery verification is composed only when the server owns both a
    # GitHub credential and a repository allowlist. A test/embedder may inject
    # a different trusted verifier explicitly. Partial configuration remains
    # unavailable rather than creating an unauthenticated fallback.
    github_ready = bool(
        app.config.get("VOSCUS_GITHUB_TOKEN")
        and app.config.get("VOSCUS_GITHUB_ALLOWED_REPOSITORIES")
    )
    if (
        service_role in {"all", "provider_gateway"}
        and app.config.get("VOSCUS_GITHUB_GATEWAY") is None
        and github_ready
    ):
        github_config = GitHubGatewayConfig.from_config(config_object)
        github_transport = HttpxTransport(
            timeout_seconds=github_config.timeout_seconds,
            max_response_bytes=github_config.max_response_bytes,
        )
        github_credential = GitHubCredential.from_config(config_object)
        app.config["VOSCUS_GITHUB_GATEWAY"] = GitHubGateway(
            db_conn, github_credential, github_transport, config=github_config,
        )
        app.config["VOSCUS_GITHUB_TRANSPORT"] = github_transport
        atexit.register(github_transport.close)

        # The read verifier shares the same server-owned credential boundary
        # and transport but remains independently injectable for embedders.
        if not callable(app.config.get("VOSCUS_RECOVERY_EVIDENCE_VERIFIER")):
            github_client = GitHubClient(
                github_credential, github_transport, github_config,
            )
            app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = GitHubEvidenceVerifier(
                github_client, github_config,
            )
            app.config["VOSCUS_GITHUB_RECOVERY_TRANSPORT"] = github_transport

    app.register_blueprint(health_blueprint)
    if service_role in {"all", "provider_gateway"}:
        app.register_blueprint(github_gateway_blueprint)
        app.register_blueprint(recovery_blueprint)
        app.register_blueprint(webhooks_github_blueprint)
        app.register_blueprint(approvals_blueprint)
        app.register_blueprint(projects_blueprint)
    if service_role in {"all", "workspace_executor"}:
        app.register_blueprint(guarded_filesystem_blueprint)
        app.register_blueprint(guarded_shell_blueprint)
        app.register_blueprint(lifecycle_blueprint)
        app.register_blueprint(decisions_blueprint)
        app.register_blueprint(admin_blueprint)
        app.register_blueprint(evaluate_blueprint)
        app.register_blueprint(executions_blueprint)
        register_completion_logger(app)
    if service_role in {"all", "git_transport_executor"}:
        app.register_blueprint(guarded_git_blueprint)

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
