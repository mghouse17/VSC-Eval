"""Guarded-git view of the shared execution capability.

The generic capability + registry live in ``voscus.capabilities``. This module
preserves a guarded-git public contract: the capability type is named
``GitExecutionCapability`` and the registry mints it and raises the guarded-git
``Authorization*Error`` classes (which are ``GuardedGitError`` subclasses).
Mirrors ``voscus.guarded_files.authorization``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from voscus.capabilities import (
    CapabilityErrorTypes,
    CapabilityRegistry as _SharedCapabilityRegistry,
    ExecutionCapability,
)
from voscus.guarded_git.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
)

__all__ = ["GitExecutionCapability", "CapabilityRegistry"]

_GIT_ERROR_TYPES = CapabilityErrorTypes(
    mismatch=AuthorizationMismatchError,
    expired=AuthorizationExpiredError,
    already_used=AuthorizationAlreadyUsedError,
)


class GitExecutionCapability(ExecutionCapability):
    """Guarded-git execution capability.

    Behaviourally identical to the shared ``ExecutionCapability``; a forged direct
    construction raises the guarded-git ``AuthorizationMismatchError``.
    """

    _construction_error = AuthorizationMismatchError


class CapabilityRegistry(_SharedCapabilityRegistry):
    """Registry that mints ``GitExecutionCapability`` and raises the guarded-git
    auth errors — preserving a guarded-git public contract."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        super().__init__(
            clock=clock,
            capability_cls=GitExecutionCapability,
            errors=_GIT_ERROR_TYPES,
        )
