"""Typed exception hierarchy for the Voscus SDK.

Every error the SDK raises is a :class:`VoscusError`. Transport failures
(connection refused, timeouts) and API failures (the server returned a
``{"error": {"code", "message"}, "request_id"}`` envelope) map to distinct,
narrowly catchable subclasses so callers can branch on failure kind without
string-matching messages.

Secret hygiene: an API error's ``message`` is the server-supplied human string
(never a secret), and no exception ever stores or renders the API key. The
:func:`map_error` factory turns a ``(status_code, body)`` pair into the right
class using both the HTTP status and the stable ``code`` from the envelope.
"""

from __future__ import annotations

from typing import Any, Mapping

__all__ = [
    "VoscusError",
    "VoscusConfigError",
    "VoscusTransportError",
    "VoscusConnectionError",
    "VoscusTimeoutError",
    "VoscusAPIError",
    "VoscusAuthenticationError",
    "VoscusValidationError",
    "VoscusPolicyNotLoadedError",
    "VoscusRateLimitError",
    "VoscusNotFoundError",
    "VoscusConflictError",
    "VoscusIdempotencyConflictError",
    "VoscusExecutionTransitionError",
    "VoscusServerError",
    "VoscusServiceUnavailableError",
    "map_error",
]


class VoscusError(Exception):
    """Base class for every error raised by the Voscus SDK."""


class VoscusConfigError(VoscusError):
    """Raised for invalid client configuration (bad api_key/base_url/knobs).

    A local, pre-flight failure — no HTTP request was attempted.
    """


# ---------------------------------------------------------------------------
# Transport-level failures (no usable HTTP response)
# ---------------------------------------------------------------------------


class VoscusTransportError(VoscusError):
    """Base class for failures that prevented obtaining an HTTP response."""


class VoscusConnectionError(VoscusTransportError):
    """The SDK could not establish/complete a connection to the server."""


class VoscusTimeoutError(VoscusTransportError):
    """The request exceeded the configured timeout."""


# ---------------------------------------------------------------------------
# API-level failures (server returned an error envelope)
# ---------------------------------------------------------------------------


class VoscusAPIError(VoscusError):
    """Base class for a structured error returned by the Voscus API.

    Carries the stable ``code``, HTTP ``status_code``, and the ``request_id``
    echoed by the server so failures are traceable. ``message`` is the
    server-supplied human string and never contains the API key.
    """

    def __init__(  # pylint: disable=too-many-arguments
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        request_id: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.request_id = request_id
        self.retry_after = retry_after

    def __str__(self) -> str:
        parts = []
        if self.status_code is not None:
            parts.append(f"HTTP {self.status_code}")
        if self.code:
            parts.append(self.code)
        prefix = " ".join(parts)
        base = f"[{prefix}] {self.message}" if prefix else self.message
        if self.request_id:
            return f"{base} (request_id={self.request_id})"
        return base


class VoscusAuthenticationError(VoscusAPIError):
    """401/403 — authentication or agent authorization failed.

    Includes ``missing_api_key``, ``invalid_api_key``, ``invalid_auth_scheme``,
    and ``agent_id_mismatch``.
    """


class VoscusValidationError(VoscusAPIError):
    """400 — the request was rejected as invalid.

    Includes ``invalid_json``, ``invalid_request``, ``invalid_action``,
    ``invalid_request_id``, and ``conflicting_auth``.
    """


class VoscusPolicyNotLoadedError(VoscusAPIError):
    """503 — the server has no usable policy/configuration to evaluate against.

    Includes ``policy_not_loaded`` and the ``*_not_configured`` codes.
    """


class VoscusRateLimitError(VoscusAPIError):
    """429 — the caller is being rate limited. ``retry_after`` may be set."""


class VoscusNotFoundError(VoscusAPIError):
    """404 — the target resource does not exist.

    Hit today by the approvals/executions SDK resources, whose server routes
    are not yet implemented ("requires a future server route").
    """


class VoscusConflictError(VoscusAPIError):
    """409 — the request conflicts with current server state."""


class VoscusIdempotencyConflictError(VoscusConflictError):
    """409 ``idempotency_conflict`` — the idempotency key was reused for a
    materially different request. Never retried by the SDK."""


class VoscusExecutionTransitionError(VoscusAPIError):
    """``invalid_execution_transition`` — a requested execution state change is
    not permitted by the server's transition matrix. Never retried."""


class VoscusServerError(VoscusAPIError):
    """500 — an internal server failure.

    Includes ``engine_error``, ``evaluation_error``, ``persistence_error``,
    and ``internal_error``.
    """


class VoscusServiceUnavailableError(VoscusAPIError):
    """502/503/504 — the service is temporarily unavailable (gateway/upstream)."""


# ---------------------------------------------------------------------------
# Envelope -> exception mapping
# ---------------------------------------------------------------------------

# Codes that, regardless of the HTTP status they arrive with, deterministically
# select a specific exception class. Checked before the status-based mapping.
_CODE_OVERRIDES: dict[str, type[VoscusAPIError]] = {
    "invalid_execution_transition": VoscusExecutionTransitionError,
    "idempotency_conflict": VoscusIdempotencyConflictError,
    "conflicting_auth": VoscusValidationError,
}

_AUTH_CODES = frozenset(
    {
        "missing_api_key",
        "invalid_api_key",
        "invalid_auth_scheme",
        "agent_id_mismatch",
        "missing_admin_key",
        "invalid_admin_key",
        "invalid_admin",
        "invalid_agent",
    }
)


def _class_for(  # pylint: disable=too-many-return-statements
    status_code: int | None, code: str | None
) -> type[VoscusAPIError]:
    if code is not None and code in _CODE_OVERRIDES:
        return _CODE_OVERRIDES[code]
    if code in _AUTH_CODES:
        return VoscusAuthenticationError
    if status_code == 400:
        return VoscusValidationError
    if status_code in (401, 403):
        return VoscusAuthenticationError
    if status_code == 404:
        return VoscusNotFoundError
    if status_code == 409:
        return VoscusConflictError
    if status_code == 429:
        return VoscusRateLimitError
    if status_code == 503:
        if code == "policy_not_loaded" or (code or "").endswith("_not_configured"):
            return VoscusPolicyNotLoadedError
        return VoscusServiceUnavailableError
    if status_code in (502, 504):
        return VoscusServiceUnavailableError
    if status_code is not None and 500 <= status_code < 600:
        return VoscusServerError
    # Any other 4xx we didn't special-case is a generic API error.
    return VoscusAPIError


def map_error(
    status_code: int,
    body: Any,
    *,
    request_id: str | None = None,
    retry_after: float | None = None,
) -> VoscusAPIError:
    """Build the typed exception for a server error response.

    ``body`` is the parsed JSON (ideally the ``{"error": {"code", "message"},
    "request_id"}`` envelope). Missing/garbled bodies degrade gracefully to a
    generic message keyed off the status code — never a raw traceback and never
    the API key.
    """
    code: str | None = None
    message: str | None = None
    envelope_rid: str | None = None
    if isinstance(body, Mapping):
        error = body.get("error")
        if isinstance(error, Mapping):
            raw_code = error.get("code")
            raw_message = error.get("message")
            code = raw_code if isinstance(raw_code, str) else None
            message = raw_message if isinstance(raw_message, str) else None
        raw_rid = body.get("request_id")
        envelope_rid = raw_rid if isinstance(raw_rid, str) else None

    if not message:
        message = f"Request failed with HTTP {status_code}"

    cls = _class_for(status_code, code)
    return cls(
        message,
        status_code=status_code,
        code=code,
        request_id=envelope_rid or request_id,
        retry_after=retry_after,
    )
