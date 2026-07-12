"""Exceptions for the voscus approvals CLI and service layer.

Kept separate from voscus.db.store.DatabaseError: approval-domain conflicts
(not found, already resolved, invalid input) map to CLI exit code 2 and must
never be confused with infrastructure-level failures (DatabaseError,
sqlite3.Error), which map to exit code 1.
"""

from __future__ import annotations


class ApprovalError(Exception):
    """Base for approval-domain errors. Maps to CLI exit code 2."""


class ApprovalNotFoundError(ApprovalError):
    """No approval exists for the given approval_id."""


class ApprovalAlreadyResolvedError(ApprovalError):
    """The approval has already transitioned out of 'pending'."""


class ApprovalValidationError(ApprovalError):
    """Caller-supplied input (approval_id, outcome, reason, reviewed_by, limit) is invalid."""


class ApprovalDatabaseConfigurationError(Exception):
    """The database could not be opened or is not on a compatible schema.

    Deliberately NOT an ApprovalError — this is an infrastructure/operational
    failure, not an approval-domain conflict, and maps to CLI exit code 1.
    """
