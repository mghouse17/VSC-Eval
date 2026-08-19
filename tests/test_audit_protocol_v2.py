"""Migration 016: execution linkage, hash protocol v2, and the linkage matrix.

Covers the audit's "weak audit linkage" finding (execution identifiers lived only
inside metadata_json) and the follow-up requirements: execution_id must be a real
hashed column, which is a hash-protocol change, and the "which events may omit
action_id" rule must be per event type rather than a single blanket claim.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.audit_hash import (
    HASH_PROTOCOL_VERSION,
    UnknownHashProtocolError,
    canonicalize_audit_row,
    resolve_protocol_version,
    verify_audit_chain,
)
from voscus.db.audit_linkage import AUDIT_LINKAGE, LINKAGE_FIELDS, linkage_violation
from voscus.db.migration_runner import apply_migrations
from voscus.db.service import DatabaseService
from voscus.db.store import _VALID_EVENT_TYPE, DatabaseError, append_audit_event, connect_db
from voscus.db.store import initialize_db
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation, TriggeredRule
from voscus.engine.orchestrator import EvaluationResult
from voscus.engine.types import FinalDecision, PolicyDecision

_MIGRATIONS = Path("src/voscus/db/migrations")


@pytest.fixture(name="conn")
def _conn():
    connection = connect_db(":memory:")
    initialize_db(connection)
    yield connection
    connection.close()


def _decision_result() -> DecisionResult:
    return DecisionResult(
        decision=FinalDecision.ALLOW,
        triggered_rules=("rule-1",),
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="ok",
        policy_decision=PolicyDecision.ALLOW,
        risk_threshold_triggered=None,
        policy_version="2026.06.09",
    )


# ---------------------------------------------------------------------------
# execution_id is a real column
# ---------------------------------------------------------------------------


def test_audit_log_has_execution_id_column_and_index(conn):
    columns = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)")}
    assert "execution_id" in columns
    assert "hash_protocol_version" in columns
    indexes = {row[1] for row in conn.execute("PRAGMA index_list(audit_log)")}
    assert "idx_audit_execution_id" in indexes


def test_execution_id_is_queryable_not_only_metadata(conn):
    """The audit's finding: the id was in metadata_json and could not be joined."""
    svc = DatabaseService(conn)
    action_id, decision_id, _ = svc.persist_evaluation(
        make_action(), _evaluation(), "req_1"
    )
    from voscus.db.execution_service import ExecutionService

    ex = ExecutionService(conn)
    execution = ex.create_execution_checked(
        action_id=action_id, decision_id=decision_id, executor_type="t",
        executor_id="e", request_id="req_1", idempotency_key="idem-audit-v2-1",
    ).execution
    rows = conn.execute(
        "SELECT event_type FROM audit_log WHERE execution_id = ?",
        (execution.execution_id,),
    ).fetchall()
    assert [r[0] for r in rows] == ["execution_recorded"]


def _evaluation() -> EvaluationResult:
    return EvaluationResult(
        decision_result=_decision_result(),
        blast_radius=make_blast_radius(),
        explanation=Explanation(
            triggered_rule=TriggeredRule(id="rule-1", name="rule-1", severity="high"),
            relevance="test",
            blast_radius_summary="test",
            recommended_action="test",
            narrative="test",
        ),
        facts_source="connector_observed",
    )


# ---------------------------------------------------------------------------
# Hash protocol v2
# ---------------------------------------------------------------------------


def test_new_rows_are_written_at_protocol_v2(conn):
    with conn:
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="system", actor_id="sys",
        )
    row = conn.execute(
        "SELECT hash_protocol_version FROM audit_log ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    assert row[0] == HASH_PROTOCOL_VERSION == 2


def test_null_protocol_version_resolves_to_v1():
    assert resolve_protocol_version({"hash_protocol_version": None}) == 1
    assert resolve_protocol_version({}) == 1


def test_unknown_hash_protocol_version_rejected():
    with pytest.raises(UnknownHashProtocolError):
        resolve_protocol_version({"hash_protocol_version": 99})
    with pytest.raises(UnknownHashProtocolError):
        resolve_protocol_version({"hash_protocol_version": "two"})


def test_v1_and_v2_canonicalization_differ():
    row = {field: None for field in ("audit_id", "action_id", "decision_id",
                                     "escalation_id", "event_type", "actor_type",
                                     "actor_id", "decision", "triggered_rules_json",
                                     "risk_scores_json", "blast_radius_json",
                                     "human_review_json", "metadata_json",
                                     "created_at")}
    row["execution_id"] = "exec-1"
    assert "execution_id" not in canonicalize_audit_row(row, version=1)
    assert "execution_id" in canonicalize_audit_row(row, version=2)


def test_tampered_hash_protocol_version_2_to_1_detected(conn):
    """Flipping a v2 row's version to 1 must fail, not silently re-canonicalize."""
    with conn:
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="system", actor_id="sys",
        )
    assert verify_audit_chain(conn).valid is True
    _bypass_append_only_update(
        conn, "UPDATE audit_log SET hash_protocol_version = 1"
    )
    result = verify_audit_chain(conn)
    assert result.valid is False
    assert result.failure_reason == "entry_hash_mismatch"


def test_unknown_hash_protocol_version_on_row_fails_verification(tmp_path):
    """A version this build cannot verify must fail, not fall back to v1.

    The CHECK constraint stops the application from writing 99, so the tamper is
    performed the way a real attacker would have to: by editing the schema of the
    database file directly.
    """
    db = tmp_path / "badversion.db"
    conn = connect_db(str(db))
    try:
        initialize_db(conn)
        with conn:
            append_audit_event(
                conn, event_type="policy_reloaded", actor_type="system",
                actor_id="sys",
            )
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()

    tampered = connect_db(str(db))
    try:
        tampered.executescript(
            "PRAGMA writable_schema = ON;"
            "UPDATE sqlite_master "
            "SET sql = replace(sql, 'hash_protocol_version IN (1, 2)', "
            "                       'hash_protocol_version IN (1, 2, 99)') "
            "WHERE type = 'table' AND name = 'audit_log';"
            "PRAGMA writable_schema = OFF;"
        )
        tampered.commit()
    finally:
        tampered.close()

    reopened = connect_db(str(db))
    try:
        reopened.execute("DROP TRIGGER IF EXISTS prevent_audit_log_update")
        reopened.execute("UPDATE audit_log SET hash_protocol_version = 99")
        reopened.commit()
        result = verify_audit_chain(reopened)
        assert result.valid is False
        assert result.failure_reason == "unknown_hash_protocol_version"
    finally:
        reopened.close()


def test_null_hash_protocol_version_on_new_row_detected(conn):
    """A v2 row whose version is nulled canonicalizes as v1 and fails."""
    with conn:
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="system", actor_id="sys",
            metadata={"x": 1},
        )
    _bypass_append_only_update(
        conn, "UPDATE audit_log SET hash_protocol_version = NULL"
    )
    result = verify_audit_chain(conn)
    assert result.valid is False
    assert result.failure_reason == "entry_hash_mismatch"


def _bypass_append_only_update(conn: sqlite3.Connection, sql: str) -> None:
    """Simulate tampering by an actor with direct file access.

    The append-only triggers stop the application; they cannot stop someone
    holding the database file, which is precisely the threat the hash chain
    exists to detect.
    """
    conn.execute("DROP TRIGGER IF EXISTS prevent_audit_log_update")
    conn.execute(sql)
    conn.commit()
    conn.execute(
        "CREATE TRIGGER prevent_audit_log_update BEFORE UPDATE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;"
    )


# ---------------------------------------------------------------------------
# Linkage matrix
# ---------------------------------------------------------------------------


def test_every_event_type_has_a_linkage_matrix_entry():
    """Adding an event type without a linkage rule is a build error.

    Keeps the matrix exhaustive rather than best-effort.
    """
    missing = sorted(_VALID_EVENT_TYPE - set(AUDIT_LINKAGE))
    assert not missing, f"event types with no linkage rule: {missing}"


def test_linkage_matrix_has_no_entries_for_unknown_event_types():
    extra = sorted(set(AUDIT_LINKAGE) - _VALID_EVENT_TYPE)
    assert not extra, f"linkage rules for non-existent event types: {extra}"


def test_linkage_rules_reference_only_known_fields():
    for event_type, rule in AUDIT_LINKAGE.items():
        assert rule.required <= set(LINKAGE_FIELDS), event_type
        assert rule.permitted <= set(LINKAGE_FIELDS), event_type
        assert rule.required <= rule.permitted, event_type


@pytest.mark.parametrize(
    "event_type",
    ["policy_reloaded", "payload_rejected_unsafe", "legacy_ledger_migrated",
     "guarded_fs_preflight_rejected", "guarded_shell_preflight_rejected",
     "guarded_git_preflight_rejected", "github_gateway_preflight_rejected",
     "operation_ledger_claimed"],
)
def test_events_that_legitimately_have_no_action_id(event_type):
    """The blanket 'only preflight events' rule was too narrow.

    A policy reload, an unsafe-payload rejection, a ledger claim and a schema
    migration all precede or stand outside any canonical action.
    """
    assert linkage_violation(
        event_type, action_id=None, decision_id=None,
        escalation_id=None, execution_id=None,
    ) is None


@pytest.mark.parametrize(
    ("event_type", "missing"),
    [
        ("action_recorded", "action_id"),
        ("decision_recorded", "decision_id"),
        ("escalation_created", "escalation_id"),
        ("execution_recorded", "execution_id"),
        ("execution_transitioned", "execution_id"),
    ],
)
def test_governance_chain_events_require_their_linkage(event_type, missing):
    violation = linkage_violation(
        event_type, action_id=None, decision_id=None,
        escalation_id=None, execution_id=None,
    )
    assert violation is not None
    assert missing in violation


def test_linkage_matrix_enforced_per_event_type(conn):
    """Enforcement happens at the single public writer, not by convention."""
    with pytest.raises(DatabaseError, match="requires"):
        with conn:
            append_audit_event(
                conn, event_type="action_recorded", actor_type="agent", actor_id="a",
            )


def test_event_must_not_carry_an_identifier_it_has_no_business_carrying(conn):
    with pytest.raises(DatabaseError, match="must not carry"):
        with conn:
            append_audit_event(
                conn, event_type="policy_reloaded", actor_type="system",
                actor_id="sys", action_id="11111111-1111-4111-8111-111111111111",
            )


def test_execution_id_requires_migration_016(tmp_path):
    """A pre-016 database cannot express execution linkage; the writer says so."""
    conn = connect_db(str(tmp_path / "old.db"))
    try:
        _apply_through(conn, "015_audit_approval_expired_events")
        with pytest.raises(DatabaseError, match="016"):
            with conn:
                append_audit_event(
                    conn, event_type="execution_transitioned", actor_type="system",
                    actor_id="sys", execution_id="e1",
                )
    finally:
        conn.close()


def _apply_through(conn: sqlite3.Connection, last_version: str) -> None:
    """Apply migrations up to and including ``last_version``."""
    import shutil
    import tempfile

    staging = Path(tempfile.mkdtemp())
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        shutil.copy(path, staging / path.name)
        if path.stem == last_version:
            break
    apply_migrations(conn, staging)


# ---------------------------------------------------------------------------
# Forward-migration from earlier schema generations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "from_version",
    [
        "001_initial",
        "005_audit_hash_chain",
        "008_executions",
        "014_github_gateway_requests",
        "015_audit_approval_expired_events",
    ],
)
def test_upgrade_from_earlier_schema_preserves_rows_and_chain(tmp_path, from_version):
    """Upgrade tests must start from real earlier databases, not only fresh ones."""
    db = tmp_path / f"{from_version}.db"
    conn = connect_db(str(db))
    try:
        _apply_through(conn, from_version)
        # Write real hash-chained history at that generation.
        hashed = from_version != "001_initial"
        if hashed:
            with conn:
                for n in range(3):
                    append_audit_event(
                        conn, event_type="policy_reloaded", actor_type="admin",
                        actor_id="root", metadata={"n": n},
                    )
            assert verify_audit_chain(conn).valid is True
        before = _snapshot(conn)

        # Now upgrade all the way forward.
        apply_migrations(conn, _MIGRATIONS)

        after = _snapshot(conn)
        assert [r["audit_id"] for r in after] == [r["audit_id"] for r in before]
        for old, new in zip(before, after):
            for key, value in old.items():
                assert new[key] == value, f"{key} changed during upgrade"
        if hashed:
            assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


def test_audit_rowid_order_preserved_by_table_recreate(tmp_path):
    """Chain order IS physical insertion order, so the copy must be ordered.

    A bare INSERT ... SELECT does not formally guarantee source scan order;
    migration 016 copies with an explicit ORDER BY rowid ASC.
    """
    conn = connect_db(str(tmp_path / "order.db"))
    try:
        _apply_through(conn, "015_audit_approval_expired_events")
        with conn:
            for n in range(25):
                append_audit_event(
                    conn, event_type="policy_reloaded", actor_type="admin",
                    actor_id="root", metadata={"n": n},
                )
        before = [
            (r[0], r[1])
            for r in conn.execute("SELECT rowid, audit_id FROM audit_log ORDER BY rowid")
        ]
        apply_migrations(conn, _MIGRATIONS)
        after = [
            (r[0], r[1])
            for r in conn.execute("SELECT rowid, audit_id FROM audit_log ORDER BY rowid")
        ]
        assert [a for _, a in after] == [a for _, a in before]
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Migration 016 fails closed
# ---------------------------------------------------------------------------


def _seed_015_with_history(db: Path, rows: int = 5) -> list[dict]:
    """Build a database at the 015 generation with real hash-chained history."""
    conn = connect_db(str(db))
    try:
        _apply_through(conn, "015_audit_approval_expired_events")
        with conn:
            for n in range(rows):
                append_audit_event(
                    conn, event_type="policy_reloaded", actor_type="admin",
                    actor_id="root", metadata={"n": n},
                )
        assert verify_audit_chain(conn).valid is True
        return _snapshot(conn)
    finally:
        conn.close()


def _full_rows(conn: sqlite3.Connection) -> list[dict]:
    conn.row_factory = sqlite3.Row
    return [
        dict(r)
        for r in conn.execute("SELECT rowid, * FROM audit_log ORDER BY rowid")
    ]


def test_migration_016_source_uses_plain_create_and_insert():
    """No IF NOT EXISTS, no OR IGNORE — both would fail open.

    IF NOT EXISTS would silently reuse an unknown leftover table as the
    destination; OR IGNORE would silently drop a conflicting row and break the
    hash chain while reporting success.
    """
    sql = (
        Path("src/voscus/db/migrations/016_audit_events_and_execution_link.sql")
        .read_text(encoding="utf-8")
    )
    assert "CREATE TABLE audit_log_v9" in sql
    assert "CREATE TABLE IF NOT EXISTS audit_log_v9" not in sql
    assert "INSERT INTO audit_log_v9" in sql
    assert "INSERT OR IGNORE INTO audit_log_v9" not in sql


def test_migration_016_aborts_when_audit_log_v9_already_exists(tmp_path):
    """A leftover destination table must abort, not be reused."""
    db = tmp_path / "leftover.db"
    before = _seed_015_with_history(db)

    conn = connect_db(str(db))
    try:
        rows_before = _full_rows(conn)
        # A crashed pre-atomic run could leave this behind. Its contents are
        # unknown, so reusing it would corrupt the rebuilt ledger.
        conn.execute("CREATE TABLE audit_log_v9 (audit_id TEXT PRIMARY KEY)")
        conn.commit()

        with pytest.raises(sqlite3.OperationalError, match="audit_log_v9"):
            apply_migrations(conn, _MIGRATIONS)

        assert "016_audit_events_and_execution_link" not in _applied(conn)
        # The original ledger is byte-for-byte intact.
        assert _snapshot(conn) == before
        assert _full_rows(conn) == rows_before
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


def test_migration_016_aborts_on_conflicting_audit_id(tmp_path):
    """A duplicate audit_id must abort the rebuild, not be silently dropped.

    OR IGNORE would have discarded the second row, breaking the hash chain at
    that point while the migration reported success. The source PK normally
    prevents duplicates, so the constraint is removed at the file level first —
    which is exactly the corrupted-source case the plain INSERT defends against.
    """
    db = tmp_path / "conflict.db"
    _seed_015_with_history(db)

    # Rebuild the SOURCE table without the audit_id PRIMARY KEY so a duplicate
    # can exist there. Done with ordinary SQL rather than writable_schema:
    # editing sqlite_master in place leaves sqlite_autoindex_audit_log_1 behind
    # as an orphan index and the database reads as malformed.
    conn = connect_db(str(db))
    try:
        columns = [
            (row[1], row[2])
            for row in conn.execute("PRAGMA table_info(audit_log)")
        ]
        col_names = [name for name, _ in columns]
        conn.executescript(
            "PRAGMA foreign_keys = OFF;\n"
            "DROP TRIGGER IF EXISTS prevent_audit_log_update;\n"
            "DROP TRIGGER IF EXISTS prevent_audit_log_delete;\n"
            "CREATE TABLE audit_log_nopk ("
            + ", ".join(f"{name} {ctype or 'TEXT'}" for name, ctype in columns)
            + ");\n"
            "INSERT INTO audit_log_nopk SELECT * FROM audit_log;\n"
            "DROP TABLE audit_log;\n"
            "ALTER TABLE audit_log_nopk RENAME TO audit_log;\n"
            "PRAGMA foreign_keys = ON;\n"
        )
        conn.commit()

        existing = conn.execute(
            "SELECT * FROM audit_log ORDER BY rowid LIMIT 1"
        ).fetchone()
        placeholders = ", ".join("?" * len(col_names))
        conn.execute(
            f"INSERT INTO audit_log ({', '.join(col_names)}) "  # nosec B608
            f"VALUES ({placeholders})",
            tuple(existing),
        )
        conn.commit()
        duplicate_id = existing[col_names.index("audit_id")]
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE audit_id = ?", (duplicate_id,)
        ).fetchone()[0] == 2

        rows_before = _full_rows(conn)

        with pytest.raises(sqlite3.IntegrityError):
            apply_migrations(conn, _MIGRATIONS)

        assert "016_audit_events_and_execution_link" not in _applied(conn)
        assert _full_rows(conn) == rows_before
        # The half-built destination is gone with the rolled-back transaction.
        tables = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "audit_log_v9" not in tables
    finally:
        conn.close()


def test_migration_016_row_count_assertion_is_present_and_in_transaction():
    """The backstop must live inside the migration, not in a caller."""
    sql = (
        Path("src/voscus/db/migrations/016_audit_events_and_execution_link.sql")
        .read_text(encoding="utf-8")
    )
    assert "_m016_rowcount_assert" in sql
    assert "CHECK (copied_all = 1)" in sql
    # The assertion must run before the source table is dropped, or it would be
    # comparing against a table that no longer exists.
    assert sql.index("_m016_rowcount_assert") < sql.index("DROP TABLE audit_log;")


def test_row_count_assertion_pattern_aborts_a_short_copy(tmp_path, ):
    """Prove the CHECK-constraint assertion actually raises and rolls back.

    Uses the same construct migration 016 uses, against a deliberately short
    copy, so the mechanism is verified rather than assumed.
    """
    import textwrap  # noqa: PLC0415

    staging = tmp_path / "m"
    staging.mkdir()
    (staging / "001_bootstrap.sql").write_text(
        "CREATE TABLE IF NOT EXISTS schema_migrations (\n"
        "    version TEXT NOT NULL PRIMARY KEY,\n"
        "    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP\n"
        ");\n"
        "INSERT OR IGNORE INTO schema_migrations (version) VALUES ('001_bootstrap');\n",
        encoding="utf-8",
    )
    (staging / "002_seed.sql").write_text(
        "-- voscus:atomic\n"
        "CREATE TABLE src (id INTEGER PRIMARY KEY);\n"
        "INSERT INTO src (id) VALUES (1), (2), (3);\n",
        encoding="utf-8",
    )
    (staging / "003_short_copy.sql").write_text(
        textwrap.dedent(
            """\
            -- voscus:atomic:rebuild
            CREATE TABLE dst (id INTEGER PRIMARY KEY);
            INSERT INTO dst (id) SELECT id FROM src WHERE id < 3;
            DROP TABLE IF EXISTS temp._assert;
            CREATE TEMP TABLE _assert (
                copied_all INTEGER NOT NULL CHECK (copied_all = 1)
            );
            INSERT INTO temp._assert (copied_all)
            SELECT CASE
                WHEN (SELECT COUNT(*) FROM dst) = (SELECT COUNT(*) FROM src)
                THEN 1 ELSE 0
            END;
            DROP TABLE temp._assert;
            """
        ),
        encoding="utf-8",
    )

    conn = connect_db(str(tmp_path / "shortcopy.db"))
    try:
        with pytest.raises(sqlite3.IntegrityError):
            apply_migrations(conn, staging)
        assert "003_short_copy" not in _applied(conn)
        tables = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "dst" not in tables
        assert conn.execute("SELECT COUNT(*) FROM src").fetchone()[0] == 3
    finally:
        conn.close()


def _applied(conn: sqlite3.Connection) -> set[str]:
    return {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}


def test_audit_chain_valid_across_protocol_v1_v2_boundary(tmp_path):
    """v1 rows and v2 rows in one chain both verify, dispatching per row."""
    conn = connect_db(str(tmp_path / "mixed.db"))
    try:
        _apply_through(conn, "015_audit_approval_expired_events")
        with conn:
            for n in range(3):
                append_audit_event(
                    conn, event_type="policy_reloaded", actor_type="admin",
                    actor_id="root", metadata={"v1": n},
                )
        apply_migrations(conn, _MIGRATIONS)
        with conn:
            for n in range(3):
                append_audit_event(
                    conn, event_type="policy_reloaded", actor_type="admin",
                    actor_id="root", metadata={"v2": n},
                )
        versions = [
            r[0] for r in conn.execute(
                "SELECT hash_protocol_version FROM audit_log ORDER BY rowid"
            )
        ]
        assert versions == [None, None, None, 2, 2, 2]
        result = verify_audit_chain(conn)
        assert result.valid is True
        assert result.checked_count == 6
    finally:
        conn.close()


def _snapshot(conn: sqlite3.Connection) -> list[dict]:
    """Snapshot every column the generation actually has.

    Migration 001 predates the hash chain, so previous_hash/entry_hash do not
    exist there; selecting them unconditionally would fail before the upgrade
    under test even runs.
    """
    conn.row_factory = sqlite3.Row
    available = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)")}
    columns = [
        name for name in (
            "audit_id", "event_type", "actor_type", "actor_id", "metadata_json",
            "previous_hash", "entry_hash", "created_at",
        )
        if name in available
    ]
    rows = conn.execute(
        f"SELECT {', '.join(columns)} FROM audit_log ORDER BY rowid"  # nosec B608
    ).fetchall()
    return [dict(r) for r in rows]


def test_metadata_still_carries_execution_id_for_historical_readers(conn):
    """Promoting the id to a column must not break readers of metadata_json."""
    svc = DatabaseService(conn)
    action_id, decision_id, _ = svc.persist_evaluation(
        make_action(), _evaluation(), "req_1"
    )
    from voscus.db.execution_service import ExecutionService

    execution = ExecutionService(conn).create_execution_checked(
        action_id=action_id, decision_id=decision_id, executor_type="t",
        executor_id="e", request_id="req_1", idempotency_key="idem-audit-v2-2",
    ).execution
    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE execution_id = ?",
        (execution.execution_id,),
    ).fetchone()
    assert json.loads(row[0])["execution_id"] == execution.execution_id


# ---------------------------------------------------------------------------
# Gate 1 item 5 — the linkage debt is paid and must stay paid
# ---------------------------------------------------------------------------


def test_action_linkage_debt_stays_paid():
    """ACTION_LINKAGE_PENDING must remain empty.

    It existed to record connector events that wrote action_id=None even though
    a canonical action existed. Every one now threads the real ids. Re-adding an
    entry would silently re-open the audit's "weak audit linkage" finding, so
    the exemption list is pinned empty rather than merely small.
    """
    from voscus.db.audit_linkage import ACTION_LINKAGE_PENDING  # noqa: PLC0415

    assert ACTION_LINKAGE_PENDING == frozenset(), sorted(ACTION_LINKAGE_PENDING)


@pytest.mark.parametrize(
    "event_type",
    [
        "guarded_fs_evaluated", "guarded_fs_blocked",
        "guarded_fs_authorization_required", "guarded_fs_execution_started",
        "guarded_fs_executed", "guarded_fs_failed",
        "guarded_shell_evaluated", "guarded_shell_blocked",
        "guarded_shell_authorization_required",
        "guarded_git_evaluated", "guarded_git_blocked",
        "guarded_git_authorization_required",
        "github_gateway_evaluated", "github_gateway_blocked",
        "github_gateway_authorization_required",
        "github_gateway_execution_started", "github_gateway_forwarded",
        "github_gateway_succeeded", "github_gateway_failed",
    ],
)
def test_connector_stage_events_require_action_and_decision(event_type):
    """These fire only after persistence, so omitting the ids is a defect."""
    violation = linkage_violation(
        event_type, action_id=None, decision_id=None,
        escalation_id=None, execution_id=None,
    )
    assert violation is not None, f"{event_type} must require linkage"
    assert "action_id" in violation


@pytest.mark.parametrize(
    "event_type",
    ["guarded_fs_preflight_rejected", "guarded_shell_preflight_rejected",
     "guarded_git_preflight_rejected", "github_gateway_preflight_rejected"],
)
def test_preflight_rejections_still_need_no_action(event_type):
    """Preflight fires BEFORE normalization; there is genuinely no action."""
    assert linkage_violation(
        event_type, action_id=None, decision_id=None,
        escalation_id=None, execution_id=None,
    ) is None
