"""Migration 030 preserves history and closes the reusable-approval bypass."""

from __future__ import annotations

import shutil
import sqlite3
import uuid
from pathlib import Path

import pytest

from tests.factories import make_action, make_policy_set
from voscus.db.migration_runner import apply_migrations
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import PolicyRule

_MIGRATION = "030_single_use_execution_authorization"
_PERM = "permission_grant"


def _migration_dirs(tmp_path: Path) -> tuple[Path, Path]:
    shipped = Path("src/voscus/db/migrations")
    through_029 = tmp_path / "through-029"
    only_030 = tmp_path / "only-030"
    through_029.mkdir()
    only_030.mkdir()
    for path in sorted(shipped.glob("*.sql")):
        if path.name <= "029_execution_request_guards.sql":
            shutil.copy2(path, through_029 / path.name)
    shutil.copy2(shipped / f"{_MIGRATION}.sql", only_030 / f"{_MIGRATION}.sql")
    return through_029, only_030


def _seed_escalate(conn: sqlite3.Connection) -> tuple[str, str, str]:
    """Persist a genuine ESCALATE action/decision/approval triple."""
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4(), action_type=_PERM)
    rule = PolicyRule(
        id="esc", conditions={"action_type": _PERM}, reason="x", description=None
    )
    result = evaluate_action(
        action=action, policy_set=make_policy_set(require_approval=(rule,))
    )
    action_id, decision_id, escalation_id = db.persist_evaluation(
        action, result, "seed"
    )
    assert escalation_id is not None
    return action_id, decision_id, escalation_id


def _seed_allow(conn: sqlite3.Connection) -> tuple[str, str]:
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4())
    result = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, escalation_id = db.persist_evaluation(
        action, result, "seed"
    )
    assert escalation_id is None
    return action_id, decision_id


def _insert_execution(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    action_id: str,
    decision_id: str,
    approval_id: str | None,
    execution_id: str,
    status: str = "pending",
    retry_of: str | None = None,
) -> None:
    """Insert one execution row, respecting PR 1's attempt-linearity indexes.

    A Decision may have only ONE root (``retry_of_execution_id IS NULL``), so a
    second execution on the same Decision must be a direct retry child. That is
    why every two-execution fixture here is a root plus its child rather than
    two roots.
    """
    conn.execute(
        "INSERT INTO executions (execution_id, action_id, decision_id, approval_id, "
        "status, executor_type, executor_id, request_id, request_fingerprint, "
        "idempotency_key, retry_of_execution_id, attempt_number) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            execution_id, action_id, decision_id, approval_id, status,
            "test", "worker", "request", f"fingerprint-{execution_id}",
            f"key-{execution_id}", retry_of, 1 if retry_of is None else 2,
        ),
    )


def _bind_approval(
    conn: sqlite3.Connection, approval_id: str, execution_id: str
) -> None:
    conn.execute(
        "UPDATE escalations SET status = 'approved', review_outcome = 'approved', "
        "identity_source = 'api_authenticated', reviewer = 'alice', "
        "authorization_consumed_at = '2026-07-22 12:00:00', "
        "authorization_capability_id = ?, authorization_execution_id = ? "
        "WHERE escalation_id = ?",
        (f"cap_{uuid.uuid4()}", execution_id, approval_id),
    )


def test_migration_retains_valid_and_terminal_legacy_rows(tmp_path):
    """History is preserved: a correctly bound live row and unbound TERMINAL rows.

    Terminal executions cannot act again, so they are kept exactly as they are
    even when their approval never recorded a consumption — the bypass they were
    created through is closed going forward, not rewritten backwards.
    """
    through_029, only_030 = _migration_dirs(tmp_path)
    conn = connect_db(str(tmp_path / "upgrade.db"))
    apply_migrations(conn, through_029)

    good_action, good_decision, good_approval = _seed_escalate(conn)
    good_execution = str(uuid.uuid4())
    stale_action, stale_decision, stale_approval = _seed_escalate(conn)
    stale_execution = str(uuid.uuid4())
    with conn:
        _insert_execution(
            conn, action_id=good_action, decision_id=good_decision,
            approval_id=good_approval, execution_id=good_execution,
            status="authorized",
        )
        _bind_approval(conn, good_approval, good_execution)
        # Authorized through the pre-030 bypass, but already finished.
        _insert_execution(
            conn, action_id=stale_action, decision_id=stale_decision,
            approval_id=stale_approval, execution_id=stale_execution,
            status="succeeded",
        )

    assert apply_migrations(conn, only_030) == [_MIGRATION]

    rows = dict(
        conn.execute(
            "SELECT execution_id, status FROM executions"
        ).fetchall()
    )
    assert rows[good_execution] == "authorized"
    assert rows[stale_execution] == "succeeded"
    assert conn.execute(
        "SELECT authorization_consumed_at a FROM escalations WHERE escalation_id = ?",
        (stale_approval,),
    ).fetchone()["a"] is None
    conn.close()


def test_migration_aborts_atomically_on_a_live_unbound_escalate_execution(tmp_path):
    through_029, only_030 = _migration_dirs(tmp_path)
    conn = connect_db(str(tmp_path / "unsafe.db"))
    apply_migrations(conn, through_029)
    action_id, decision_id, approval_id = _seed_escalate(conn)
    with conn:
        # EXECUTING with an approval that records no consumption: it can still
        # dispatch, so the invariant cannot be asserted over this database.
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            approval_id=approval_id, execution_id=str(uuid.uuid4()),
            status="executing",
        )

    with pytest.raises(sqlite3.IntegrityError, match="safe = 1"):
        apply_migrations(conn, only_030)

    assert conn.execute(
        "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", (_MIGRATION,)
    ).fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE ?",
        ("%escalate_authorization%",),
    ).fetchone()[0] == 0
    conn.close()


def test_migration_aborts_when_the_approval_names_a_different_execution(tmp_path):
    """Consumed is not enough — it must be consumed BY THIS execution."""
    through_029, only_030 = _migration_dirs(tmp_path)
    conn = connect_db(str(tmp_path / "crossbound.db"))
    apply_migrations(conn, through_029)
    action_id, decision_id, approval_id = _seed_escalate(conn)
    winner, loser = str(uuid.uuid4()), str(uuid.uuid4())
    with conn:
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            approval_id=approval_id, execution_id=winner, status="authorized",
        )
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            approval_id=approval_id, execution_id=loser, status="authorized",
            retry_of=winner,
        )
        _bind_approval(conn, approval_id, winner)

    with pytest.raises(sqlite3.IntegrityError, match="safe = 1"):
        apply_migrations(conn, only_030)
    assert conn.execute(
        "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", (_MIGRATION,)
    ).fetchone()[0] == 0
    conn.close()


def test_allow_executions_are_unaffected_by_the_guard(tmp_path):
    """The guard derives ESCALATE from the Decision, so ALLOW is never touched."""
    through_029, only_030 = _migration_dirs(tmp_path)
    conn = connect_db(str(tmp_path / "allow.db"))
    apply_migrations(conn, through_029)
    action_id, decision_id = _seed_allow(conn)
    execution_id = str(uuid.uuid4())
    with conn:
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id, approval_id=None,
            execution_id=execution_id, status="executing",
        )

    assert apply_migrations(conn, only_030) == [_MIGRATION]

    # And an ALLOW execution can still be authorized and started afterwards.
    action_id2, decision_id2 = _seed_allow(conn)
    fresh = str(uuid.uuid4())
    with conn:
        _insert_execution(
            conn, action_id=action_id2, decision_id=decision_id2, approval_id=None,
            execution_id=fresh,
        )
        conn.execute(
            "UPDATE executions SET status = 'authorized' WHERE execution_id = ?",
            (fresh,),
        )
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (fresh,)
    ).fetchone()["status"] == "authorized"
    conn.close()
