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


SUPPORTED_EVENT_TYPES: frozenset[str] = frozenset(
    {"push", "pull_request", "create", "delete"}
)

# Pull-request actions that represent code being written or updated.
# Anything not listed here and not "closed" raises UnsupportedGitHubEventError —
# unknown PR actions are never silently mapped to a default action type.
_PR_CODE_WRITE_ACTIONS: frozenset[str] = frozenset(
    {"opened", "synchronize", "reopened"}
)
