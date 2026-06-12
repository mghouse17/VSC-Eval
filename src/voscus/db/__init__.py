"""Voscus Core SQLite persistence layer."""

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
    "DatabaseError",
    "append_audit_event",
    "connect_db",
    "create_escalation",
    "initialize_db",
    "record_action",
    "record_decision",
    "resolve_escalation",
]
