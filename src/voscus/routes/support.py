"""Shared route helpers for HTTP errors, header-key auth, and request IDs."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
import hmac
from typing import Any
from uuid import uuid4

from flask import Response, current_app, jsonify, request
from werkzeug.exceptions import BadRequest

from voscus.engine.action_schema import Action
# Re-exported for existing consumers (routes/decisions.py, routes/evaluate.py)
# that import ENGINE_EVALUATION_ERRORS from this module. Canonical definition
# lives in voscus.engine.errors — Flask-independent, so non-web callers (the
# CLI) can use the same tuple without pulling Flask into their import graph.
from voscus.engine.errors import ENGINE_EVALUATION_ERRORS

__all__ = [
    "ENGINE_EVALUATION_ERRORS",
    "AuthenticatedPrincipal",
    "AuthResult",
    "RequestDataResult",
    "error_response",
    "inject_request_id",
    "request_id_error",
    "resolve_header_request_id",
    "apply_body_request_id",
    "check_agent_api_key",
    "authorize_admin",
    "require_admin_principal",
    "require_agent_for_action",
    "load_json_object_request",
    "reject_unknown_top_level_fields",
    "ALLOWED_TOP_LEVEL_REQUEST_FIELDS",
    "hierarchy_conflict_error",
    "PROJECT_KEY_HEADER",
    "LEGACY_PROJECT_KEY_HEADER",
    "read_project_key",
]

# The caller-supplied Project *lookup key* travels in a header. The Phase 1
# spelling, X-Voscus-Project-ID, is a misnomer: it has never carried a durable
# projects.project_id, only the lookup key (docs/phase2-scope.md §10.6). The
# correct spelling is served alongside it and the old one stays a deprecated
# alias.
#
# Neither header's value is EVER interpreted as a raw project_id. Both are
# resolved through ProjectService.resolve_key_for_agent, so a caller cannot
# choose or spoof a Project identity by putting a UUID in a header.
PROJECT_KEY_HEADER = "X-Voscus-Project-Key"
LEGACY_PROJECT_KEY_HEADER = "X-Voscus-Project-ID"

# Shared top-level request-body allowlist for the authenticated evaluation
# endpoints (POST /decisions and POST /evaluate). Both routes reject any other
# top-level field through reject_unknown_top_level_fields() so their request
# contracts cannot drift apart. Defined once here — the single source of truth.
ALLOWED_TOP_LEVEL_REQUEST_FIELDS = frozenset({"action", "request_id"})

# Printable ASCII only (0x20 space through 0x7E tilde). Rejects control
# characters (newlines, carriage returns, null bytes, etc.) before they can
# reach audit logs or downstream systems.
REQUEST_ID_RE = re.compile(r"^[\x20-\x7E]+$")
REQUEST_ID_MAX_LEN = 128


@dataclass(frozen=True, kw_only=True)
class AuthenticatedPrincipal:
    """Authenticated caller identity for route authorization decisions."""

    kind: str
    id: str


@dataclass(frozen=True, kw_only=True)
class AuthResult:
    """Result of authenticating a request."""

    principal: AuthenticatedPrincipal | None = None
    error: Response | None = None


@dataclass(frozen=True, kw_only=True)
class RequestDataResult:
    """Result of loading and validating a JSON object request body."""

    data: dict[str, Any] | None = None
    error: Response | None = None


def error_response(status_code: int, code: str, message: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status_code
    return response


def inject_request_id(response: Response, request_id: str) -> Response:
    """Patch request_id into the JSON body of an existing Response object."""
    body = response.get_json(force=True, silent=True)
    if isinstance(body, dict):
        body["request_id"] = request_id
        new_response = jsonify(body)
        new_response.status_code = response.status_code
        return new_response
    return response


def request_id_error(status: int, code: str, message: str, request_id: str) -> Response:
    """Build an error_response and stamp it with the given request_id."""
    return inject_request_id(error_response(status, code, message), request_id)


def hierarchy_conflict_error(exc: Exception, request_id: str) -> Response:
    """Map a hierarchy-linkage failure to its 409.

    One helper for every route so the three codes cannot drift apart the way
    the pre-Phase-2 mapping did (/decisions answered 400 and 404 where the
    guarded and GitHub routes answered 409 for the same input).

    The code comes from the exception's own ``code`` attribute, so adding a
    hierarchy error cannot silently fall through to a generic message. Lifecycle
    *state* errors are deliberately NOT handled here: a terminal session and a
    malformed hierarchy need different fixes from the caller.
    """
    return request_id_error(409, exc.code, str(exc), request_id)


def read_project_key(request_id: str) -> tuple[str | None, Response | None]:
    """Read the Project lookup key from either header spelling.

    Returns ``(project_key, error)``. ``project_key`` is ``None`` when neither
    header is present — callers decide what an absent key means for them
    (routes resolve it to the deployment's default key, which must itself have
    been explicitly provisioned).

    Fails closed on ambiguity: presenting both spellings with **different**
    values is a ``400``, never a silent pick. Two competing meanings for one
    concept is exactly the confusion this rename exists to end. Identical
    values are accepted, so a client can safely emit both during a rollout.
    """
    modern = request.headers.get(PROJECT_KEY_HEADER)
    legacy = request.headers.get(LEGACY_PROJECT_KEY_HEADER)
    if modern is not None and legacy is not None and modern.strip() != legacy.strip():
        return None, request_id_error(
            400, "conflicting_project_headers",
            f"{PROJECT_KEY_HEADER} and {LEGACY_PROJECT_KEY_HEADER} disagree; "
            f"send one, or send both with the same value",
            request_id,
        )
    return (modern if modern is not None else legacy), None


def resolve_header_request_id() -> tuple[str, bool, Response | None]:
    """Validate the X-Request-ID header.

    Returns (request_id, header_was_present, error). When the header is absent,
    a fresh uuid4 is minted. When validation fails, the error response uses a
    fresh uuid4 as its own request_id (the caller's malformed value cannot be
    trusted for the id itself).
    """
    header_rid = request.headers.get("X-Request-ID", "").strip()
    if not header_rid:
        return str(uuid4()), False, None
    if len(header_rid) > REQUEST_ID_MAX_LEN:
        return (
            "",
            True,
            request_id_error(
                400, "invalid_request_id",
                "X-Request-ID must not exceed 128 characters",
                str(uuid4()),
            ),
        )
    if not REQUEST_ID_RE.match(header_rid):
        return (
            "",
            True,
            request_id_error(
                400, "invalid_request_id",
                "X-Request-ID must contain only printable ASCII characters",
                str(uuid4()),
            ),
        )
    return header_rid, True, None


def apply_body_request_id(data: dict[str, Any], request_id: str) -> tuple[str, Response | None]:
    """Validate an optional body request_id override.

    Only meaningful when the header was absent (callers decide whether to
    invoke this). Returns (possibly-updated request_id, error).
    """
    body_rid = data.get("request_id")
    if body_rid is None:
        return request_id, None
    if not isinstance(body_rid, str) or not body_rid.strip():
        return request_id, request_id_error(
            400, "invalid_request_id", "request_id must be a non-empty string", request_id,
        )
    if len(body_rid) > REQUEST_ID_MAX_LEN:
        return request_id, request_id_error(
            400, "invalid_request_id",
            "request_id must not exceed 128 characters",
            request_id,
        )
    if not REQUEST_ID_RE.match(body_rid):
        return request_id, request_id_error(
            400, "invalid_request_id",
            "request_id must contain only printable ASCII characters",
            request_id,
        )
    return body_rid.strip(), None


def _resolve_presented_agent_key() -> tuple[str | None, Response | None]:
    """Resolve the presented agent API key from the request's auth headers.

    Two headers are accepted, for backward compatibility with the original
    ``X-Voscus-API-Key`` scheme and the canonical SDK ``Authorization: Bearer``
    scheme. Precedence and conflict rules (see docs/api.md "Authentication"):

    - If ``Authorization`` is present it MUST use the Bearer scheme, otherwise
      ``401 invalid_auth_scheme`` (no silent fallback to X-Voscus-API-Key —
      a malformed Authorization header is a client error, not absence).
    - If both a Bearer token and ``X-Voscus-API-Key`` are present with
      DIFFERENT values → ``400 conflicting_auth`` (the server never silently
      picks one). Identical values are accepted.
    - Otherwise the Bearer token, else ``X-Voscus-API-Key``, is the presented
      key; if neither is present → ``401 missing_api_key``.

    Returns ``(presented_key, None)`` on success, or ``(None, error_response)``.
    The presented key value is never logged or echoed in any error message.
    """
    authorization = request.headers.get("Authorization")
    # An empty / whitespace-only Authorization header is treated as absent
    # rather than as a malformed scheme (clients do not intentionally send it).
    bearer_token: str | None = None
    if authorization is not None and authorization.strip():
        parts = authorization.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            return None, error_response(
                401, "invalid_auth_scheme",
                "Authorization header must use the Bearer scheme",
            )
        bearer_token = parts[1].strip()

    header_key = request.headers.get("X-Voscus-API-Key")
    header_key = header_key if header_key else None  # empty -> absent

    if (
        bearer_token is not None
        and header_key is not None
        and not hmac.compare_digest(bearer_token, header_key)
    ):
        return None, error_response(
            400, "conflicting_auth",
            "Authorization and X-Voscus-API-Key credentials conflict",
        )

    presented = bearer_token or header_key
    if not presented:
        return None, error_response(
            401, "missing_api_key",
            "Missing Authorization: Bearer or X-Voscus-API-Key credentials",
        )
    return presented, None


def check_agent_api_key() -> AuthResult:
    """Authenticate an agent API key from request headers."""
    agent_keys: dict[str, str] = current_app.config.get("VOSCUS_AGENT_KEYS") or {}
    if not agent_keys:
        return AuthResult(
            error=error_response(
                503, "api_keys_not_configured", "Agent API keys are not configured"
            )
        )
    supplied, auth_error = _resolve_presented_agent_key()
    if auth_error is not None:
        return AuthResult(error=auth_error)
    # Iterate all keys with constant-time comparison to prevent timing attacks.
    # No early break on match — always evaluate every key.
    matched_agent_id: str | None = None
    for known_key, agent_id in agent_keys.items():
        if _credential_matches(supplied, known_key):
            matched_agent_id = agent_id
    if matched_agent_id is None:
        return AuthResult(error=error_response(403, "invalid_api_key", "Invalid API key"))
    return AuthResult(principal=AuthenticatedPrincipal(kind="agent", id=matched_agent_id))


def authorize_admin() -> AuthResult:
    operator_keys: dict[str, str] = current_app.config.get("VOSCUS_OPERATOR_KEYS") or {}
    legacy_shared = current_app.config.get("VOSCUS_ADMIN_KEY")
    if not operator_keys and not legacy_shared:
        return AuthResult(
            error=error_response(
                503, "admin_key_not_configured", "Admin key is not configured"
            )
        )
    supplied = request.headers.get("X-Voscus-Admin-Key")
    if not supplied:
        return AuthResult(
            error=error_response(401, "missing_admin_key", "Missing X-Voscus-Admin-Key header")
        )
    matched_operator: str | None = None
    for known_key, operator_id in operator_keys.items():
        if _credential_matches(supplied, known_key):
            matched_operator = operator_id
    if matched_operator is not None:
        return AuthResult(
            principal=AuthenticatedPrincipal(kind="admin", id=matched_operator)
        )
    if legacy_shared and hmac.compare_digest(supplied, legacy_shared):
        # Compatibility only.  This identity is explicitly shared and approval
        # persistence marks it as such; it must never be presented as individual
        # human provenance.
        return AuthResult(
            principal=AuthenticatedPrincipal(kind="admin", id="shared:legacy-admin")
        )
    return AuthResult(error=error_response(403, "invalid_admin_key", "Invalid admin key"))


def _credential_matches(supplied: str, configured: str) -> bool:
    """Constant-time plaintext or ``sha256:<hex>`` credential verification."""
    if configured.startswith("sha256:"):
        digest = hashlib.sha256(supplied.encode("utf-8")).hexdigest()
        return hmac.compare_digest(digest, configured.removeprefix("sha256:"))
    return hmac.compare_digest(supplied, configured)


def require_admin_principal(principal: AuthenticatedPrincipal) -> AuthResult:
    """Authorize an already-authenticated admin principal."""
    if principal.kind != "admin":
        return AuthResult(error=error_response(403, "invalid_admin", "Admin access required"))
    return AuthResult(principal=principal)


def require_agent_for_action(
    principal: AuthenticatedPrincipal, action_data: Action | Any
) -> AuthResult:
    """Authorize an agent principal against the action's agent_id.

    Accepts either a canonical Action (preferred — compares
    action_data.agent_id directly, the same object the caller will evaluate)
    or a raw dict (legacy path, still used by /decisions for its
    pre-canonicalization authorization order). Any other type skips the
    agent_id comparison.
    """
    if principal.kind != "agent":
        return AuthResult(error=error_response(403, "invalid_agent", "Agent access required"))
    if isinstance(action_data, Action):
        action_agent_id: Any = action_data.agent_id
    elif isinstance(action_data, dict):
        action_agent_id = action_data.get("agent_id")
    else:
        action_agent_id = None
    if isinstance(action_data, (Action, dict)) and action_agent_id != principal.id:
        return AuthResult(
            error=error_response(
                403, "agent_id_mismatch", "API key does not match action agent_id"
            )
        )
    return AuthResult(principal=principal)


def load_json_object_request(*, required_fields: tuple[str, ...]) -> RequestDataResult:
    """Load a JSON object request and verify required top-level fields."""
    try:
        data = request.get_json(force=False, silent=False)
    except BadRequest:
        return RequestDataResult(
            error=error_response(400, "invalid_json", "Request body must be valid JSON")
        )

    if not isinstance(data, dict):
        return RequestDataResult(
            error=error_response(
                400, "invalid_request", "Request body must be a JSON object"
            )
        )

    missing = [key for key in required_fields if key not in data]
    if missing:
        message = f"Missing required request field(s): {', '.join(missing)}"
        return RequestDataResult(error=error_response(400, "invalid_request", message))

    return RequestDataResult(data=data)


def reject_unknown_top_level_fields(
    data: dict[str, Any], request_id: str
) -> Response | None:
    """Reject any top-level field outside ALLOWED_TOP_LEVEL_REQUEST_FIELDS.

    Returns a request-id-stamped 400 ``invalid_request`` response when ``data``
    contains any unsupported top-level field, or None when the body is clean.
    The message is generic and never echoes the attacker-controlled field name.
    Shared by POST /decisions and POST /evaluate so the two authenticated
    evaluation endpoints enforce one identical request-body contract.
    """
    if set(data) - ALLOWED_TOP_LEVEL_REQUEST_FIELDS:
        return request_id_error(
            400, "invalid_request", "Request contains unsupported fields", request_id
        )
    return None
