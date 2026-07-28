"""Typed, sanitized errors for the GitHub gateway.

Mirrors the guarded-connector contract: every public failure is a
``GitHubGatewayError`` (a ``ValueError``) with a stable ``code`` and a generic
``public_message``. Response errors additionally carry the real upstream status
code, a **safe** GitHub message, and the GitHub request-id — never a token, header,
body, or credential-bearing URL. Approval-denial outcomes reuse the agent-runtime
error vocabulary (imported by the coordinator), not redefined here.
"""

from __future__ import annotations

from voscus.capabilities import (
    CapabilityAlreadyUsedError,
    CapabilityExpiredError,
    CapabilityMismatchError,
)

__all__ = [
    "GitHubGatewayError",
    "CapabilityUnavailableError",
    "InvalidRepositoryError",
    "RepositoryNotAllowedError",
    "UnsupportedOperationError",
    "InvalidRequestError",
    "CallerHeaderRejectedError",
    "ContentTooLargeError",
    "ExpectedShaRequiredError",
    "ProtectedResourceError",
    "ObservationUnavailableError",
    "AuthorizationMismatchError",
    "AuthorizationExpiredError",
    "AuthorizationAlreadyUsedError",
    "PreflightStaleError",
    "IdempotencyConflictError",
    "GitHubApiError",
    "GitHubAuthorizationError",
    "GitHubResourceNotFoundError",
    "GitHubConflictError",
    "GitHubValidationError",
    "GitHubRateLimitedError",
    "GitHubUpstreamError",
    "GitHubTimeoutError",
]


class GitHubGatewayError(ValueError):
    """Base class for every GitHub gateway failure."""

    code: str = "github_gateway_error"
    _default_message = "The GitHub gateway operation could not be completed."

    def __init__(
        self, public_message: str | None = None, *, detail: str | None = None
    ) -> None:
        self.public_message = public_message or self._default_message
        self.detail = detail
        super().__init__(self.public_message)


class CapabilityUnavailableError(GitHubGatewayError):
    """The gateway is not configured (e.g. no token / no allowlist)."""

    code = "capability_unavailable"
    _default_message = "The GitHub gateway is not available."


class InvalidRepositoryError(GitHubGatewayError):
    """The repository identifier is malformed (not canonical owner/repository)."""

    code = "invalid_repository"
    _default_message = "The repository identifier is invalid."


class RepositoryNotAllowedError(GitHubGatewayError):
    """The repository is not on the configured allowlist."""

    code = "repository_not_allowed"
    _default_message = "The repository is not permitted by the gateway."


class UnsupportedOperationError(GitHubGatewayError):
    """The requested operation/field is not supported."""

    code = "unsupported_operation"
    _default_message = "The requested GitHub operation is not supported."


class InvalidRequestError(GitHubGatewayError):
    """The typed request is malformed or self-inconsistent."""

    code = "invalid_request"
    _default_message = "The GitHub request is invalid."


class CallerHeaderRejectedError(GitHubGatewayError):
    """The caller supplied a forbidden header (Authorization/Cookie/URL/etc.)."""

    code = "caller_header_rejected"
    _default_message = "Caller-supplied credentials or URLs are not permitted."


class ContentTooLargeError(GitHubGatewayError):
    """Repository content exceeds the configured maximum."""

    code = "content_too_large"
    _default_message = "The content exceeds the configured maximum size."


class ExpectedShaRequiredError(GitHubGatewayError):
    """Overwriting existing content requires an expected blob SHA."""

    code = "expected_sha_required"
    _default_message = "Overwriting existing content requires an expected SHA."


class ProtectedResourceError(GitHubGatewayError):
    """A structurally protected resource (default branch, protected tag) was targeted."""

    code = "protected_resource"
    _default_message = "The targeted resource is protected and cannot be modified."


class ObservationUnavailableError(GitHubGatewayError):
    """Security-relevant GitHub state could not be observed (fail closed)."""

    code = "observation_unavailable"
    _default_message = "The GitHub state required to decide could not be observed."


class AuthorizationMismatchError(CapabilityMismatchError, GitHubGatewayError):
    """A capability does not match the operation being executed."""

    code = "authorization_mismatch"
    _default_message = "The authorization does not match this operation."


class AuthorizationExpiredError(CapabilityExpiredError, GitHubGatewayError):
    """A capability's time-to-live has elapsed."""

    code = "authorization_expired"
    _default_message = "The authorization has expired."


class AuthorizationAlreadyUsedError(CapabilityAlreadyUsedError, GitHubGatewayError):
    """A single-use capability was already claimed or consumed."""

    code = "authorization_already_used"
    _default_message = "The authorization has already been used."


class PreflightStaleError(GitHubGatewayError):
    """Security-critical remote state changed between assessment and forwarding."""

    code = "preflight_stale"
    _default_message = "Remote state changed since the operation was assessed."


class IdempotencyConflictError(GitHubGatewayError):
    """The idempotency key was reused with a materially different request."""

    code = "idempotency_conflict"
    _default_message = "The idempotency key was reused with a different request."


class GitHubApiError(GitHubGatewayError):
    """Base for upstream GitHub API failures (safe fields only)."""

    code = "github_api_error"
    _default_message = "The GitHub API returned an error."

    def __init__(  # pylint: disable=too-many-arguments
        self,
        public_message: str | None = None,
        *,
        detail: str | None = None,
        status_code: int | None = None,
        github_message: str | None = None,
        github_request_id: str | None = None,
        retry_after_seconds: float | None = None,
    ) -> None:
        self.status_code = status_code
        self.github_message = github_message
        self.github_request_id = github_request_id
        self.retry_after_seconds = retry_after_seconds
        super().__init__(public_message, detail=detail)


class GitHubAuthorizationError(GitHubApiError):
    """GitHub returned 401/403 (the gateway's own credential/permission)."""

    code = "github_authorization_error"
    _default_message = "GitHub rejected the request's authorization."


class GitHubResourceNotFoundError(GitHubApiError):
    """GitHub returned 404."""

    code = "github_not_found"
    _default_message = "The GitHub resource was not found."


class GitHubConflictError(GitHubApiError):
    """GitHub returned 409 (e.g. a merge conflict / stale ref)."""

    code = "github_conflict"
    _default_message = "The GitHub request conflicted with the current state."


class GitHubValidationError(GitHubApiError):
    """GitHub returned 422 (unprocessable)."""

    code = "github_validation_error"
    _default_message = "GitHub rejected the request as invalid."


class GitHubRateLimitedError(GitHubApiError):
    """GitHub returned 429 / a rate-limit response."""

    code = "github_rate_limited"
    _default_message = "GitHub rate-limited the request."


class GitHubUpstreamError(GitHubApiError):
    """GitHub returned a 5xx server error."""

    code = "github_upstream_error"
    _default_message = "GitHub returned a server error."


class GitHubTimeoutError(GitHubApiError):
    """The GitHub request timed out at the transport layer."""

    code = "github_timeout"
    _default_message = "The GitHub request timed out."
