"""Validated configuration for the GitHub gateway (never holds the token).

The token lives only in ``auth.GitHubCredential``; this config carries the
non-secret settings (allowlist, policy, protected refs, limits, TTLs). ``from_config``
fails closed (``CapabilityUnavailableError``) when the allowlist is empty or the API
base is unsafe. Requires an HTTPS API base except an explicitly-allowed localhost
test server.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from voscus.config import Config
from voscus.github_gateway.errors import CapabilityUnavailableError

__all__ = ["GitHubGatewayConfig", "canonical_repository"]

# owner/repository — GitHub owner and repo name character sets (no path traversal).
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(value, high))


def _split_csv(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in str(raw).split(",") if item.strip())


def canonical_repository(identifier: str) -> str:
    """Validate and canonicalize an ``owner/repository`` identifier.

    Rejects raw URLs, path traversal, and malformed owner/name. Returns the exact
    ``owner/repository`` string used everywhere (payload, capability, path, audit).
    """
    ident = (identifier or "").strip()
    if "://" in ident or ident.count("/") != 1 or ".." in ident:
        raise ValueError("repository must be a bare owner/repository identifier")
    owner, _, repo = ident.partition("/")
    if not _OWNER_RE.match(owner) or not _REPO_RE.match(repo):
        raise ValueError("repository owner or name is malformed")
    return f"{owner}/{repo}"


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitHubGatewayConfig:
    """Resolved, validated non-secret configuration for the GitHub gateway."""

    api_base: str
    allowed_repositories: frozenset[str]
    policy_path: Path
    protected_branches: frozenset[str]
    protected_tags: tuple[str, ...]
    allowed_workflows: frozenset[str]
    timeout_seconds: int
    max_response_bytes: int
    max_content_bytes: int
    default_capability_ttl_seconds: int
    max_capability_ttl_seconds: int

    def __post_init__(self) -> None:
        parsed = urlparse(self.api_base)
        is_localhost = parsed.hostname in {"localhost", "127.0.0.1"}
        if parsed.scheme != "https" and not (parsed.scheme == "http" and is_localhost):
            raise CapabilityUnavailableError(
                detail="the GitHub API base must be https (or http on localhost for tests)"
            )
        if not self.allowed_repositories:
            raise CapabilityUnavailableError(
                detail="VOSCUS_GITHUB_ALLOWED_REPOSITORIES must list at least one repository"
            )
        for name in ("timeout_seconds", "max_response_bytes", "max_content_bytes",
                     "max_capability_ttl_seconds"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise CapabilityUnavailableError(detail=f"{name} must be a positive integer")
        object.__setattr__(
            self, "default_capability_ttl_seconds",
            _clamp(self.default_capability_ttl_seconds, 1, self.max_capability_ttl_seconds),
        )

    @classmethod
    def from_config(cls, config: type[Config] = Config) -> "GitHubGatewayConfig":
        """Build from the Voscus ``Config``, failing closed if unconfigured."""
        repositories = frozenset(
            canonical_repository(item)
            for item in _split_csv(getattr(config, "VOSCUS_GITHUB_ALLOWED_REPOSITORIES", ""))
        )
        return cls(
            api_base=str(getattr(config, "VOSCUS_GITHUB_API_BASE")).rstrip("/"),
            allowed_repositories=repositories,
            policy_path=Path(getattr(config, "VOSCUS_GITHUB_POLICY_PATH")),
            protected_branches=frozenset(
                _split_csv(getattr(config, "VOSCUS_GITHUB_PROTECTED_BRANCHES", ""))
            ),
            protected_tags=_split_csv(getattr(config, "VOSCUS_GITHUB_PROTECTED_TAGS", "")),
            allowed_workflows=frozenset(
                _split_csv(getattr(config, "VOSCUS_GITHUB_ALLOWED_WORKFLOWS", ""))
            ),
            timeout_seconds=int(getattr(config, "VOSCUS_GITHUB_TIMEOUT_SECONDS")),
            max_response_bytes=int(getattr(config, "VOSCUS_GITHUB_MAX_RESPONSE_BYTES")),
            max_content_bytes=int(getattr(config, "VOSCUS_GITHUB_MAX_CONTENT_BYTES")),
            default_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_GITHUB_CAPABILITY_TTL_SECONDS")
            ),
            max_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_GITHUB_MAX_CAPABILITY_TTL_SECONDS")
            ),
        )

    @classmethod
    def for_test(cls, **overrides) -> "GitHubGatewayConfig":
        """Build a config for tests/embedders (localhost API base by default)."""
        params: dict = {
            "api_base": "https://api.github.com",
            "allowed_repositories": frozenset({"octocat/hello-world"}),
            "policy_path": Path("policies/github.yaml"),
            "protected_branches": frozenset({"main", "master"}),
            "protected_tags": ("v*",),
            "allowed_workflows": frozenset({"deploy.yml", "ci.yml"}),
            "timeout_seconds": 30,
            "max_response_bytes": 10_485_760,
            "max_content_bytes": 1_048_576,
            "default_capability_ttl_seconds": 300,
            "max_capability_ttl_seconds": 1800,
        }
        params.update(overrides)
        return cls(**params)

    def is_repository_allowed(self, repository: str) -> bool:
        """True if the canonical ``owner/repository`` is on the allowlist."""
        return repository in self.allowed_repositories

    def is_protected_branch(self, branch: str) -> bool:
        """True if a branch name is protected (exact match)."""
        return branch in self.protected_branches

    def is_protected_tag(self, tag: str) -> bool:
        """True if a tag matches a protected glob pattern."""
        return any(fnmatch.fnmatch(tag, pattern) for pattern in self.protected_tags)

    def is_workflow_allowed(self, workflow_id: str) -> bool:
        """True if a workflow file/id is on the dispatch allowlist."""
        return workflow_id in self.allowed_workflows
