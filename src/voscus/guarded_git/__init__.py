"""Voscus guarded git capability (Phase 3).

An optional, in-process guarded connector for ``git commit`` and ``git push``,
governed through the existing decision engine, policy system, capability system,
execution lifecycle, approval workflow, audit chain, and agent runtime. Force
pushes, non-fast-forward/history rewrites, and protected-branch pushes are
independently detected (never trusting the caller's flags); git executes with
``shell=False`` and a fixed trusted binary. Enabled by ``VOSCUS_WORKSPACE_ROOT``;
fails closed when unconfigured.
"""

from __future__ import annotations

from voscus.capabilities import ActorIdentity
from voscus.guarded_git.authorization import GitExecutionCapability
from voscus.guarded_git.config import GuardedGitConfig
from voscus.guarded_git.errors import (
    AuthorizationRequiredError,
    GuardedGitError,
    OperationBlockedError,
)
from voscus.guarded_git.models import (
    GitCommitRequest,
    GitExecutionResult,
    GitOperation,
    GitPublicOutcome,
    GitPushRequest,
    GitPushUpdate,
)
from voscus.guarded_git.repository import GitRepositoryInspector, make_git_runner
from voscus.guarded_git.service import GitRuntimeConnector, GuardedGit

__all__ = [
    "GuardedGit",
    "GitRuntimeConnector",
    "GuardedGitConfig",
    "GitExecutionCapability",
    "GitRepositoryInspector",
    "make_git_runner",
    "GitCommitRequest",
    "GitPushRequest",
    "GitPushUpdate",
    "GitOperation",
    "GitPublicOutcome",
    "GitExecutionResult",
    "GuardedGitError",
    "OperationBlockedError",
    "AuthorizationRequiredError",
    "ActorIdentity",
]
