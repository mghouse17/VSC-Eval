"""GitHub connector for Voscus Core."""

from voscus.connectors.github.connector import GitHubConnector
from voscus.connectors.github.types import (
    SUPPORTED_EVENT_TYPES,
    GitHubAuthenticationError,
    GitHubConnectorError,
    InvalidGitHubEventError,
    MissingGitHubFieldError,
    UnsupportedGitHubEventError,
)

__all__ = [
    "SUPPORTED_EVENT_TYPES",
    "GitHubAuthenticationError",
    "GitHubConnector",
    "GitHubConnectorError",
    "InvalidGitHubEventError",
    "MissingGitHubFieldError",
    "UnsupportedGitHubEventError",
]
