"""Voscus GitHub gateway (Phase 1 extension).

The exclusive credential + API boundary for governed GitHub operations. Agents hold
no GitHub token; they submit typed requests to the gateway, which owns the token,
independently normalizes and observes each request, evaluates it through the
existing decision engine, forwards it only when authorized (ALLOW/WARN auto,
ESCALATE after approval, BLOCK never), and returns the real upstream result. Built
on the shared ``voscus.transport`` abstraction; enabled by ``VOSCUS_GITHUB_TOKEN`` +
``VOSCUS_GITHUB_ALLOWED_REPOSITORIES``; fails closed when unconfigured.
"""

from __future__ import annotations

from voscus.capabilities import ActorIdentity
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import (
    GitHubApiError,
    GitHubGatewayError,
    IdempotencyConflictError,
)
from voscus.github_gateway.models import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubGatewayResult,
    GitHubOperation,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.github_gateway.recovery import GitHubEvidenceVerifier, GitHubStateEvidence
from voscus.github_gateway.service import GitHubGateway

__all__ = [
    "GitHubGateway",
    "GitHubGatewayConfig",
    "GitHubCredential",
    "GitHubGatewayResult",
    "GitHubOperation",
    "CreatePullRequest",
    "UpdatePullRequest",
    "MergePullRequest",
    "DeleteBranch",
    "UpdateRepositoryContent",
    "TriggerWorkflow",
    "CreateRelease",
    "GitHubGatewayError",
    "GitHubApiError",
    "IdempotencyConflictError",
    "ActorIdentity",
    "GitHubEvidenceVerifier",
    "GitHubStateEvidence",
]
