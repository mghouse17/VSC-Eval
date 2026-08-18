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
    "VoscusInvalidResponseError",
    "VoscusValidationError",
    "VoscusPolicyNotLoadedError",
    "VoscusRateLimitError",
    "VoscusNotFoundError",
    "VoscusConflictError",
    "VoscusApprovalPendingError",
    "VoscusApprovalAlreadyConsumedError",
    "VoscusApprovalNotAuthorizableError",
    "VoscusIdempotencyConflictError",
    "VoscusExecutionTransitionError",
    "VoscusExecutionLeaseError",
    "VoscusServerError",
    "VoscusServiceUnavailableError",
    "VoscusApprovalError",
    "VoscusApprovalRejectedError",
    "VoscusApprovalExpiredError",
    "VoscusApprovalCancelledError",
    "VoscusApprovalWaitTimeoutError",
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


class VoscusInvalidResponseError(VoscusError):
    """The server answered, but the answer could not be believed.

    A malformed or incomplete SUCCESS response — undecodable JSON, or a body
    whose shape does not satisfy the model it claims to be. Deliberately NOT a
    :class:`VoscusValidationError`: that class means *the caller sent something
    invalid* and is raised for authoritative ``400`` responses and local
    request-side checks. Conflating the two would let a broken server look like
    a caller mistake.

    This is an OUTAGE condition. An unreadable response is not an ALLOW, a WARN,
    an approval, or a success, and a caller must fail closed on it exactly as it
    would on a connection refusal.
    """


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


class VoscusApprovalPendingError(VoscusConflictError):
    """409 ``approval_pending`` with the persisted governance linkage ids."""

    def __init__(
        self, message: str, *, approval_id: str | None = None,
        action_id: str | None = None, decision_id: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.approval_id = approval_id
        self.action_id = action_id
        self.decision_id = decision_id


class VoscusApprovalAlreadyConsumedError(VoscusConflictError):
    """409 ``approval_already_consumed`` — the approval already authorized an
    Execution.

    An approval is a SINGLE-USE execution authorization, not a reusable permit.
    Retrying will never succeed: the losing Execution stays PENDING and a new
    Decision + Approval are required. Never retried by the SDK.
    """


class VoscusApprovalNotAuthorizableError(VoscusConflictError):
    """The approval cannot authorize an execution, for a reason other than reuse.

    Covers ``approval_superseded``, ``approval_stale_policy``,
    ``approval_conditions_unsupported``, ``approval_provenance_unverified``,
    ``approval_binding_mismatch``, ``approval_capability_unrecoverable``,
    ``approval_rejected``, ``approval_cancelled``, ``approval_not_approved`` and
    ``approval_not_authorizable``. Distinct from
    :class:`VoscusAuthenticationError`: the API key was accepted — it is the
    *approval* that fails to authorize, so re-authenticating cannot help.
    """


class VoscusIdempotencyConflictError(VoscusConflictError):
    """409 ``idempotency_conflict`` — the idempotency key was reused for a
    materially different request. Never retried by the SDK."""


class VoscusExecutionAttemptConflictError(VoscusConflictError):
    """409 ``execution_attempt_conflict`` -- the Decision already has its root
    attempt, or the retry parent already has its one child. Never retried."""


class VoscusExecutionTransitionError(VoscusAPIError):
    """``invalid_execution_transition`` — a requested execution state change is
    not permitted by the server's transition matrix. Never retried."""


class VoscusExecutionLeaseError(VoscusConflictError):
    """A remote worker lease is busy, fenced, expired, or no longer reclaimable."""


class VoscusServerError(VoscusAPIError):
    """500 — an internal server failure.

    Includes ``engine_error``, ``evaluation_error``, ``persistence_error``,
    and ``internal_error``.
    """


class VoscusServiceUnavailableError(VoscusAPIError):
    """502/503/504 — the service is temporarily unavailable (gateway/upstream)."""


# ---------------------------------------------------------------------------
# Approval-wait outcomes (client-side; raised by approvals.wait / wait_for_approval)
# ---------------------------------------------------------------------------
# These are NOT envelope-mapped API errors — they represent the terminal outcome
# of the Option-B approval-wait contract. Payloads are typed ``Any`` to avoid an
# import cycle with voscus_sdk.models.approvals (which imports this module).


class VoscusApprovalError(VoscusError):
    """Base class for the terminal outcomes of ``wait_for_approval`` (Option B).

    Carries the ``approval_id`` the caller waited on.
    """

    def __init__(self, message: str, *, approval_id: str | None = None) -> None:
        super().__init__(message)
        self.approval_id = approval_id


class _VoscusApprovalTerminalError(VoscusApprovalError):
    """Shared base for a non-approved *terminal* approval status.

    Carries the terminal ``Approval`` model (typed ``Any`` to avoid a cycle).
    """

    def __init__(
        self, message: str, *, approval: Any = None, approval_id: str | None = None
    ) -> None:
        super().__init__(message, approval_id=approval_id)
        self.approval = approval


class VoscusApprovalRejectedError(_VoscusApprovalTerminalError):
    """The awaited approval reached terminal status ``REJECTED``."""


class VoscusApprovalExpiredError(_VoscusApprovalTerminalError):
    """The awaited approval reached terminal status ``EXPIRED`` (server-side expiry).

    Distinct from a client-side polling timeout (:class:`VoscusApprovalWaitTimeoutError`).
    """


class VoscusApprovalCancelledError(_VoscusApprovalTerminalError):
    """The awaited approval reached terminal status ``CANCELLED``."""


class VoscusApprovalWaitTimeoutError(VoscusApprovalError):
    """The client-side polling deadline elapsed before a terminal status.

    A *client* condition — deliberately distinct from the server-side ``EXPIRED``
    status (:class:`VoscusApprovalExpiredError`). ``last_status`` is the last
    non-terminal status observed (typed ``Any``); ``elapsed`` is seconds waited.
    """

    def __init__(
        self,
        message: str,
        *,
        approval_id: str | None = None,
        elapsed: float | None = None,
        last_status: Any = None,
    ) -> None:
        super().__init__(message, approval_id=approval_id)
        self.elapsed = elapsed
        self.last_status = last_status


# ---------------------------------------------------------------------------
# Envelope -> exception mapping
# ---------------------------------------------------------------------------

# Codes that, regardless of the HTTP status they arrive with, deterministically
# select a specific exception class. Checked before the status-based mapping.
_CODE_OVERRIDES: dict[str, type[VoscusAPIError]] = {
    "invalid_execution_transition": VoscusExecutionTransitionError,
    "idempotency_conflict": VoscusIdempotencyConflictError,
    "execution_attempt_conflict": VoscusExecutionAttemptConflictError,
    "conflicting_auth": VoscusValidationError,
    "execution_lease_busy": VoscusExecutionLeaseError,
    "execution_lease_fenced": VoscusExecutionLeaseError,
    "execution_deadline_exceeded": VoscusExecutionLeaseError,
    "execution_outcome_unknown": VoscusExecutionLeaseError,
    # Approval-authorization failures. Mapped by CODE, which is why
    # approval_provenance_unverified reaches VoscusApprovalNotAuthorizableError
    # instead of falling through to VoscusAuthenticationError on its 403: the
    # API key was accepted, and it is the approval that cannot authorize.
    "approval_already_consumed": VoscusApprovalAlreadyConsumedError,
    "approval_superseded": VoscusApprovalNotAuthorizableError,
    "approval_stale_policy": VoscusApprovalNotAuthorizableError,
    "approval_conditions_unsupported": VoscusApprovalNotAuthorizableError,
    "approval_provenance_unverified": VoscusApprovalNotAuthorizableError,
    "approval_binding_mismatch": VoscusApprovalNotAuthorizableError,
    "approval_capability_unrecoverable": VoscusApprovalNotAuthorizableError,
    "approval_rejected": VoscusApprovalNotAuthorizableError,
    "approval_cancelled": VoscusApprovalNotAuthorizableError,
    "approval_not_approved": VoscusApprovalNotAuthorizableError,
    "approval_not_authorizable": VoscusApprovalNotAuthorizableError,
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

    if code == "approval_pending":
        def _link(name: str) -> str | None:
            value = body.get(name) if isinstance(body, Mapping) else None
            return value if isinstance(value, str) else None

        return VoscusApprovalPendingError(
            message, status_code=status_code, code=code,
            request_id=envelope_rid or request_id, retry_after=retry_after,
            approval_id=_link("approval_id"), action_id=_link("action_id"),
            decision_id=_link("decision_id"),
        )

    cls = _class_for(status_code, code)
    return cls(
        message,
        status_code=status_code,
        code=code,
        request_id=envelope_rid or request_id,
        retry_after=retry_after,
    )
