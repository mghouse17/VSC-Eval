"""Guarded-shell view of the shared execution capability (D0/D7).

Reuses the shared ``voscus.capabilities`` mechanism; the registry mints a
``ShellExecutionCapability`` and raises the guarded-shell ``Authorization*Error``
classes.
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from voscus.capabilities import (
    CapabilityErrorTypes,
    CapabilityRegistry as _SharedCapabilityRegistry,
    ExecutionCapability,
)
from voscus.guarded_shell.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
)

__all__ = ["ShellExecutionCapability", "CapabilityRegistry"]

_SHELL_ERROR_TYPES = CapabilityErrorTypes(
    mismatch=AuthorizationMismatchError,
    expired=AuthorizationExpiredError,
    already_used=AuthorizationAlreadyUsedError,
)


class ShellExecutionCapability(ExecutionCapability):
    """Guarded-shell execution capability (forged construction → shell auth error)."""

    _construction_error = AuthorizationMismatchError


class CapabilityRegistry(_SharedCapabilityRegistry):
    """Registry that mints ``ShellExecutionCapability`` and raises shell auth errors."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        super().__init__(
            clock=clock,
            capability_cls=ShellExecutionCapability,
            errors=_SHELL_ERROR_TYPES,
        )
