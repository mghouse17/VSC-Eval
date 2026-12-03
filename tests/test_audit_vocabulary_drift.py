"""The audit event vocabulary is defined in four places. They must agree.

Adding an event type means touching:

1. the ``event_type`` CHECK constraint, widened by a migration;
2. ``voscus.db.store._VALID_EVENT_TYPE``, the application allowlist;
3. ``voscus.db.audit_linkage.AUDIT_LINKAGE``, the per-type linkage rule;
4. the live database, which is (1) as actually applied.

``test_audit_protocol_v2.py`` already pins 2 against 3. Nothing pinned either
against the schema, so a type could be accepted by ``append_audit_event`` and
then rejected by SQLite -- or legal in the database and unreachable from Python.
The first failure mode is the dangerous one: it surfaces at the moment a
lifecycle mutation tries to record itself, turning a governance write into a
runtime error on a path that is supposed to be the reliable one.

Both directions are checked, and deliberately by different means. Python to
SQLite is checked **behaviourally** -- every type is really appended to a real
database -- because that also exercises the linkage rules and the foreign keys.
SQLite to Python is checked by reading the constraint back out of
``sqlite_master``, which is the only way to see a value the application has no
name for.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime

import pytest

from tests.approvals_support import escalating_delete
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.audit_linkage import AUDIT_LINKAGE
from voscus.db.service import DatabaseService
from voscus.db.store import _VALID_EVENT_TYPE, DatabaseError, append_audit_event, connect_db
from voscus.db.store import initialize_db
from voscus.domain_model.enums import ExecutionStatus
from voscus.domain_model.execution import Execution
from voscus.domain_model.common import compute_request_fingerprint


def _schema_event_types(conn: sqlite3.Connection) -> set[str]:
    """The event_type values the live CHECK constraint actually admits.

    Parsed from ``sqlite_master`` because there is no other way to enumerate
    them: a value legal in the database but absent from Python is invisible to
    every other test in this suite.
    """
    sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'audit_log'"
    ).fetchone()["sql"]
    match = re.search(r"CHECK\s*\(\s*event_type\s+IN\s*\((.*?)\)\s*\)", sql, re.DOTALL)
    assert match, "audit_log has no event_type CHECK constraint"
    return set(re.findall(r"'([^']+)'", match.group(1)))


def _governance_chain(conn, tmp_path):
    """Real action/decision/escalation/execution rows to hang linkage on.

    ``audit_log`` carries foreign keys to all four tables, so a type whose
    linkage rule REQUIRES one cannot be appended against invented ids -- the
    insert would fail on the FK rather than on the vocabulary, and the test
    would be measuring the wrong thing.
    """
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    action, evaluation = escalating_delete(workspace)
    service = DatabaseService(conn)
    action_id, decision_id, escalation_id = service.persist_evaluation(
        action, evaluation, "vocabulary-fixture",
    )
    assert escalation_id is not None, "the fixture depends on an ESCALATE decision"

    fingerprint = compute_request_fingerprint(
        operation="create_execution", action_id=action_id, decision_id=decision_id,
        approval_id=None, project_id=None, session_id=None, run_id=None,
        executor_type="test", executor_id="test",
    )
    execution = Execution(
        action_id=action_id, decision_id=decision_id, approval_id=None,
        status=ExecutionStatus.PENDING, executor_type="test", executor_id="test",
        request_id="vocabulary-fixture", request_fingerprint=fingerprint,
        idempotency_key="vocabulary-fixture", created_at=datetime.now(UTC),
    )
    with conn:
        domain_store.insert_execution(conn, execution)
    return {
        "action_id": action_id,
        "decision_id": decision_id,
        "escalation_id": escalation_id,
        "execution_id": execution.execution_id,
    }


@pytest.fixture(name="seeded")
def _seeded(tmp_path):
    conn = connect_db(str(tmp_path / "vocabulary.db"))
    initialize_db(conn)
    ids = _governance_chain(conn, tmp_path)
    yield conn, ids
    conn.close()


def test_every_python_event_type_is_accepted_by_the_live_schema(seeded):
    """Behavioural, one real append per type.

    A type that Python permits but the CHECK rejects would fail at the exact
    moment a lifecycle mutation records itself -- committing nothing, and taking
    the mutation down with it.
    """
    conn, ids = seeded
    for event_type in sorted(_VALID_EVENT_TYPE):
        rule = AUDIT_LINKAGE[event_type]
        linkage = {name: ids[name] for name in rule.required}
        with conn:
            append_audit_event(
                conn, event_type=event_type, actor_type="system",
                actor_id="voscus-core", metadata={"probe": event_type}, **linkage,
            )
    stored = {
        row["event_type"] for row in conn.execute(
            "SELECT DISTINCT event_type FROM audit_log"
        ).fetchall()
    }
    assert _VALID_EVENT_TYPE <= stored
    assert verify_audit_chain(conn).valid is True


def test_the_schema_admits_no_event_type_python_cannot_name(seeded):
    """The other direction: a value legal in SQLite but unreachable from Python.

    Harmless at write time and corrosive at read time -- a timeline reader
    enumerating known types would silently omit those rows, producing a history
    that looks complete and is not.
    """
    conn, _ids = seeded
    assert _schema_event_types(conn) == _VALID_EVENT_TYPE


def test_the_new_project_lifecycle_types_are_present_in_every_definition(seeded):
    """Named explicitly, so this chunk's own additions cannot be half-applied."""
    conn, _ids = seeded
    for event_type in ("project_updated", "project_archived"):
        assert event_type in _VALID_EVENT_TYPE, "missing from the application allowlist"
        assert event_type in AUDIT_LINKAGE, "missing from the linkage matrix"
        assert event_type in _schema_event_types(conn), "missing from the CHECK"


def test_the_types_added_by_034_and_036_survived_this_chunks_migration(seeded):
    """Migration 039 rebuilt audit_log, and a rebuild is where a type gets lost.

    039's CHECK had to be copied from 036 -- the most recent rebuild -- not from
    032, the most recent one that happened to mention Projects. Sourcing from
    032 would have dropped both of these silently on any database that held no
    rows of either type.
    """
    conn, _ids = seeded
    schema_types = _schema_event_types(conn)
    for event_type in ("hierarchy_link_rejected", "action_relationship_recorded"):
        assert event_type in schema_types
        assert event_type in _VALID_EVENT_TYPE


def test_an_unknown_event_type_is_refused_by_both_layers(seeded):
    """Neither layer may be the only thing standing."""
    conn, _ids = seeded
    with pytest.raises(DatabaseError, match="event_type must be one of"):
        append_audit_event(
            conn, event_type="not_a_real_event", actor_type="system", actor_id="x",
        )
    # And directly, past the application guard.
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                """INSERT INTO audit_log
                   (audit_id, event_type, actor_type, actor_id)
                   VALUES ('probe', 'not_a_real_event', 'system', 'x')""",
            )
