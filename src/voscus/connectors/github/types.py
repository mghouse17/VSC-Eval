"""Error hierarchy and event-type constants for the GitHub connector."""

from __future__ import annotations


class GitHubConnectorError(Exception):
    """Base error for all GitHub connector failures."""


class UnsupportedGitHubEventError(GitHubConnectorError):
    """Raised for event types (or pull_request actions) the connector does not support."""


class InvalidGitHubEventError(GitHubConnectorError):
    """Raised when an event payload is structurally invalid."""


class MissingGitHubFieldError(InvalidGitHubEventError):
    """Raised when a required GitHub field is absent. Names the field, never dumps the payload."""


class GitHubAuthenticationError(GitHubConnectorError):
    """Reserved for future authenticated API enrichment. Must never contain the token value."""


class GitHubEvaluationError(GitHubConnectorError):
    """Core-engine evaluation of a normalized GitHub event failed.

    Chained from the original engine error; the public message never contains
    token values, payload contents, or internal engine detail.
    """


class GitHubSignatureVerificationError(GitHubConnectorError):
    """The GitHub webhook signature is missing, malformed, or invalid.

    Covers missing headers, wrong prefixes/types, non-ASCII or non-hex digests,
    wrong digest lengths, and actual HMAC mismatches — one sanitized public
    exception for all signature failures. Messages never contain the secret,
    the supplied signature, or the body.
    """


class GitHubWebhookConfigurationError(GitHubConnectorError):
    """Webhook verification is misconfigured (missing/empty secret).

    Distinct from signature failure — configuration failures and authentication
    failures must not share an error type.
    """


SUPPORTED_EVENT_TYPES: frozenset[str] = frozenset(
    {"push", "pull_request", "create", "delete"}
)

# Upper bound on the X-GitHub-Delivery header value accepted anywhere in the
# connector — one constant shared by normalization and webhook verification.
MAX_DELIVERY_ID_LENGTH = 256


def validate_delivery_id(delivery_id: object, *, required: bool) -> str | None:
    """Validate and normalize a GitHub delivery id (X-GitHub-Delivery).

    required=False accepts None (offline normalization derives a canonical
    event-hash id instead); required=True is the webhook-verification
    contract. Whitespace is stripped so " x " and "x" derive the same
    Action id. Raises InvalidGitHubEventError for any other invalid value.
    """
    if delivery_id is None and not required:
        return None
    if not isinstance(delivery_id, str):
        raise InvalidGitHubEventError("delivery_id must be a non-empty string")
    delivery_id = delivery_id.strip()
    if not delivery_id:
        raise InvalidGitHubEventError("delivery_id must be a non-empty string")
    if len(delivery_id) > MAX_DELIVERY_ID_LENGTH:
        raise InvalidGitHubEventError(
            f"delivery_id must be <= {MAX_DELIVERY_ID_LENGTH} characters"
        )
    return delivery_id

# Pull-request actions that represent code being written or updated.
# Anything not listed here and not "closed" raises UnsupportedGitHubEventError —
# unknown PR actions are never silently mapped to a default action type.
_PR_CODE_WRITE_ACTIONS: frozenset[str] = frozenset(
    {"opened", "synchronize", "reopened"}
)
