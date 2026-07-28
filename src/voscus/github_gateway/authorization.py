"""Gateway view of the shared execution capability.

The generic capability + registry live in ``voscus.capabilities``. This preserves a
gateway-specific contract: the capability is ``GitHubExecutionCapability`` and the
registry raises the gateway ``Authorization*Error`` classes. Mirrors
``voscus.guarded_git.authorization``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from voscus.capabilities import (
    CapabilityErrorTypes,
    CapabilityRegistry as _SharedCapabilityRegistry,
    ExecutionCapability,
)
from voscus.github_gateway.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
)

__all__ = ["GitHubExecutionCapability", "CapabilityRegistry"]

_GH_ERROR_TYPES = CapabilityErrorTypes(
    mismatch=AuthorizationMismatchError,
    expired=AuthorizationExpiredError,
    already_used=AuthorizationAlreadyUsedError,
)


class GitHubExecutionCapability(ExecutionCapability):
    """GitHub gateway execution capability (a forged construction raises mismatch)."""

    _construction_error = AuthorizationMismatchError


class CapabilityRegistry(_SharedCapabilityRegistry):
    """Registry that mints ``GitHubExecutionCapability`` and raises gateway errors."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        super().__init__(
            clock=clock,
            capability_cls=GitHubExecutionCapability,
            errors=_GH_ERROR_TYPES,
        )
