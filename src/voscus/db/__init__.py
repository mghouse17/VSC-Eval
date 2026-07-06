"""Voscus Core SQLite persistence layer."""

from voscus.db.audit_hash import AuditChainVerificationResult, HASH_PROTOCOL_VERSION, verify_audit_chain
from voscus.db.service import DatabaseService
from voscus.db.store import (
    DatabaseError,
    append_audit_event,
    connect_db,
    create_escalation,
    initialize_db,
    record_action,
    record_decision,
    resolve_escalation,
)

__all__ = [
    "AuditChainVerificationResult",
    "HASH_PROTOCOL_VERSION",
    "DatabaseError",
    "DatabaseService",
    "append_audit_event",
    "connect_db",
    "create_escalation",
    "initialize_db",
    "record_action",
    "record_decision",
    "resolve_escalation",
    "verify_audit_chain",
]
