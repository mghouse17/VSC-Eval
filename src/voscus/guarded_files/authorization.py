"""Guarded-filesystem view of the shared execution capability (D0/S9).

The generic capability + registry live in ``voscus.capabilities``. This module
preserves the guarded-filesystem public contract exactly: the capability type is
still named ``FilesystemExecutionCapability`` and the registry still mints it and
raises the guarded-files ``Authorization*Error`` classes (which are
``GuardedFilesystemError`` subclasses). Both symbols keep their original import
path (``voscus.guarded_files.authorization``).
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from voscus.capabilities import (
    CapabilityErrorTypes,
    CapabilityRegistry as _SharedCapabilityRegistry,
    ExecutionCapability,
)
from voscus.guarded_files.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
)

__all__ = ["FilesystemExecutionCapability", "CapabilityRegistry"]

_GF_ERROR_TYPES = CapabilityErrorTypes(
    mismatch=AuthorizationMismatchError,
    expired=AuthorizationExpiredError,
    already_used=AuthorizationAlreadyUsedError,
)


class FilesystemExecutionCapability(ExecutionCapability):
    """Guarded-filesystem execution capability.

    Behaviourally identical to the shared ``ExecutionCapability``; a forged direct
    construction raises the guarded-files ``AuthorizationMismatchError``.
    """

    _construction_error = AuthorizationMismatchError


class CapabilityRegistry(_SharedCapabilityRegistry):
    """Registry that mints ``FilesystemExecutionCapability`` and raises the
    guarded-files auth errors — preserving the original public contract."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        super().__init__(
            clock=clock,
            capability_cls=FilesystemExecutionCapability,
            errors=_GF_ERROR_TYPES,
        )
