"""GitHub connector for Voscus Core."""

from voscus.connectors.github.connector import GitHubConnector
from voscus.connectors.github.types import (
    SUPPORTED_EVENT_TYPES,
    GitHubAuthenticationError,
    GitHubConnectorError,
    GitHubEvaluationError,
    GitHubSignatureVerificationError,
    GitHubWebhookConfigurationError,
    InvalidGitHubEventError,
    MissingGitHubFieldError,
    UnsupportedGitHubEventError,
)
from voscus.connectors.github.verification import (
    GitHubWebhookVerifier,
    VerifiedGitHubEvent,
)

__all__ = [
    "SUPPORTED_EVENT_TYPES",
    "GitHubAuthenticationError",
    "GitHubConnector",
    "GitHubConnectorError",
    "GitHubEvaluationError",
    "GitHubSignatureVerificationError",
    "GitHubWebhookConfigurationError",
    "GitHubWebhookVerifier",
    "InvalidGitHubEventError",
    "MissingGitHubFieldError",
    "UnsupportedGitHubEventError",
    "VerifiedGitHubEvent",
]
