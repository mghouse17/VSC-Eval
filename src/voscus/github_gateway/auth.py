"""GitHub credential loading + isolation (D1).

The token lives only inside a ``GitHubCredential`` whose ``repr``/``str`` are
redacted, so it can never be printed, logged, or serialized by accident. Only
``authorization_header()`` (used by ``GitHubClient``) ever materializes the bearer
value. The token is never stored in config, the database, audit metadata, results,
or exceptions.
"""

from __future__ import annotations

from voscus.config import Config
from voscus.github_gateway.errors import CapabilityUnavailableError

__all__ = ["GitHubCredential"]

_TEST_TOKEN = "ghp_test_token_not_a_real_credential"  # nosec B105 - test-only placeholder


class GitHubCredential:
    """A redacted holder for the GitHub token (never printed/serialized)."""

    __slots__ = ("_token",)

    def __init__(self, token: str) -> None:
        if not isinstance(token, str) or not token.strip():
            raise CapabilityUnavailableError(detail="VOSCUS_GITHUB_TOKEN is not configured")
        self._token = token

    def authorization_header(self) -> str:
        """Return the ``Authorization`` header value (the only token materialization)."""
        return f"Bearer {self._token}"

    def __repr__(self) -> str:
        return "GitHubCredential(<redacted>)"

    __str__ = __repr__

    @classmethod
    def from_config(cls, config: type[Config] = Config) -> "GitHubCredential":
        """Load the token from config, failing closed if it is missing."""
        token = getattr(config, "VOSCUS_GITHUB_TOKEN", None)
        if not token or not str(token).strip():
            raise CapabilityUnavailableError(detail="VOSCUS_GITHUB_TOKEN is not configured")
        return cls(str(token))

    @classmethod
    def for_test(cls, token: str = _TEST_TOKEN) -> "GitHubCredential":
        """A deterministic test credential (never a real token)."""
        return cls(token)
