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


class DatabaseConfigurationError(Exception):
    """The database could not be opened or is not on a compatible schema.

    Deliberately NOT an ApprovalError/AuditValidationError — this is an
    infrastructure/operational failure, not a domain-level conflict, and
    maps to CLI exit code 1. Shared by both the approvals and audit CLIs.
    """


# Deprecated alias — kept for backward compatibility with any caller still
# using the old, approval-specific name. Prefer DatabaseConfigurationError.
ApprovalDatabaseConfigurationError = DatabaseConfigurationError


class AuditValidationError(Exception):
    """Caller-supplied audit filter input (agent_id, action_type, decision,
    since, limit) is invalid. Maps to CLI exit code 2.

    Deliberately NOT related to ApprovalError — a different domain.
    """
