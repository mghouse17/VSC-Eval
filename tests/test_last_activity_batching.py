"""`last_activity_for` — one derivation, bounded cost, and no silent tolerance.

`tests/test_last_activity.py` pins *what counts* as activity. This module pins
the three properties the batched form adds, each of which a plausible
implementation gets wrong:

**It must agree with the singular derivation, exactly.** The obvious batching --
push ``MAX`` into SQL and return it -- truncates, because ``strftime('%f')``
resolves to milliseconds while ``insert_run`` stamps its columns microseconds
apart. That would change a value the existing contract already fixes.

**Its cost must not scale with the result.** Deriving per row is ~6 queries
each; a 50-item page would cost ~300. The guarantee is not "few queries", it is
"the same number for one row as for many", so that is what is asserted.

**Unreadable must not be quietly treated as absent.** A nullable column that is
NULL contributes nothing; a non-null value SQLite cannot parse raises. An
``ifnull(strftime(...), <floor>)`` would collapse those two into "no activity"
and lose the corrupt record silently.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests.activity_corpus import (
    MIXED_SHAPE_INSTANTS,
    insert_action_at,
    seed_mixed_timestamp_runs,
    unguarded_sort_key_writes,
)
from tests.project_provisioning import provision_project
from tests.query_count_support import (
    assert_query_count_is_independent_of_page_size,
    count_queries,
)
from voscus.db.last_activity import (
    MalformedActivityTimestampError,
    last_activity_for,
    run_last_activity_at,
    session_last_activity_at,
)
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.store import connect_db, initialize_db


@pytest.fixture(name="db")
def _db(tmp_path):
    """A real migrated database on disk.

    A file rather than ``:memory:`` because the corpus writes through raw SQL
    and the service layer on the same connection, and the migration chain is
    what installs the triggers those writes must satisfy.
    """
    conn = connect_db(str(tmp_path / "activity.db"))
    initialize_db(conn)
    provision_project(conn, project_key="pk", agent_ids=("agent-1", "agent-2"))
    try:
        yield conn
    finally:
        conn.close()


# --- one derivation, not two -------------------------------------------------

def test_the_batched_result_equals_the_singular_one_for_every_run(db):
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    run_ids = [entry.run_id for entry in corpus]

    batched = last_activity_for(db, scope="run_id", scope_ids=run_ids)

    assert batched == {rid: run_last_activity_at(db, rid) for rid in run_ids}


def test_the_batched_result_equals_the_singular_one_for_every_session(db):
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    session_ids = [entry.session_id for entry in corpus]

    batched = last_activity_for(db, scope="session_id", scope_ids=session_ids)

    assert batched == {sid: session_last_activity_at(db, sid) for sid in session_ids}


def test_microsecond_precision_survives_the_millisecond_normalization(db):
    """The SQL maximum is a *narrowing* step, never the answer itself.

    ``insert_run`` writes ``started_at``/``updated_at`` microseconds apart, so a
    value taken straight from ``MAX(strftime('%…%f', …))`` would be truncated to
    milliseconds. Returning a microsecond component that is not a whole number
    of milliseconds is only possible if Python finished the comparison.
    """
    service = SessionRunLifecycleService(db)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="pk", agent_name="a",
        metadata={}, operation_key="s-precision",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="pk",
        objective="o", metadata={}, operation_key="r-precision",
    )
    db.commit()

    activity = run_last_activity_at(db, run.run_id)

    assert activity is not None
    stored = db.execute(
        "SELECT started_at, updated_at FROM runs WHERE run_id = ?", (run.run_id,),
    ).fetchone()
    assert activity == max(
        datetime.fromisoformat(value) for value in tuple(stored) if value
    )


# --- mixed stored shapes -----------------------------------------------------

def test_a_space_form_timestamp_can_outrank_an_iso_one_on_the_same_day(db):
    """Text order and time order disagree; the derivation must follow time.

    Both values share a date prefix, so a lexical comparison ranks the ISO
    13:00 above the space-form 14:00 -- ``' '`` (0x20) sorts before ``'T'``.
    """
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    target = corpus[0]
    insert_action_at(
        db, action_id="later-space-form", created_at="2099-03-01 23:00:00",
        project_id=db.execute(
            "SELECT project_id FROM runs WHERE run_id = ?", (target.run_id,),
        ).fetchone()["project_id"],
        session_id=target.session_id, run_id=target.run_id,
    )
    db.commit()

    activity = last_activity_for(db, scope="run_id", scope_ids=[target.run_id])

    assert activity[target.run_id].hour == 23


def test_a_non_utc_offset_resolves_to_its_real_utc_instant(db):
    """``+05:30`` and ``-05:00`` rows must compare as their true instants.

    A corpus of ``+00:00`` values alone cannot tell a correct instant from a
    mislabelled one, which is why the corpus carries a half-hour offset.

    The assertion is on the **instant**, not on ``.hour``. ``parse_timestamp``
    deliberately leaves an aware value on the offset it arrived with, so this
    returns ``15:30+05:30`` rather than ``10:00+00:00`` -- the same moment, a
    different spelling. Converting to one wire form is ``format_utc``'s job at
    the serialization boundary, not the derivation's. Asserting on ``.hour``
    here would be testing the spelling and would fail against correct code.
    """
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    by_stored = {entry.stored_timestamp: entry for entry in corpus}

    plus_530 = by_stored[MIXED_SHAPE_INSTANTS[2]]
    minus_500 = by_stored[MIXED_SHAPE_INSTANTS[4]]
    activity = last_activity_for(
        db, scope="run_id", scope_ids=[plus_530.run_id, minus_500.run_id],
    )

    assert activity[plus_530.run_id] == datetime(2099, 3, 1, 10, 0, tzinfo=UTC)
    assert activity[minus_500.run_id] == datetime(2099, 3, 1, 12, 0, tzinfo=UTC)
    # ...and the two orderings agree, which is what the read model relies on.
    assert activity[plus_530.run_id] < activity[minus_500.run_id]


def test_every_corpus_run_orders_by_instant_not_by_stored_text(db):
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    activity = last_activity_for(
        db, scope="run_id", scope_ids=[entry.run_id for entry in corpus],
    )

    # The corpus is declared oldest-first by instant; sorting the stored strings
    # would give a different order, which is what makes this discriminating.
    by_instant = [activity[entry.run_id] for entry in corpus]
    assert by_instant == sorted(by_instant)
    assert sorted(MIXED_SHAPE_INSTANTS) != list(MIXED_SHAPE_INSTANTS)


# --- bounded cost ------------------------------------------------------------

def test_the_query_count_does_not_grow_with_the_number_of_scopes(db):
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    run_ids = [entry.run_id for entry in corpus]
    assert len(run_ids) > 1

    assert_query_count_is_independent_of_page_size(
        db,
        small=lambda: last_activity_for(db, scope="run_id", scope_ids=run_ids[:1]),
        large=lambda: last_activity_for(db, scope="run_id", scope_ids=run_ids),
        label="last_activity_for(run_id)",
    )


def test_the_batched_form_is_cheaper_than_deriving_each_run_separately(db):
    """The reason the batched entry point exists, stated as an assertion."""
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    run_ids = [entry.run_id for entry in corpus]

    _batched, batched_log = count_queries(
        db, lambda: last_activity_for(db, scope="run_id", scope_ids=run_ids),
    )
    _singular, singular_log = count_queries(
        db, lambda: [run_last_activity_at(db, rid) for rid in run_ids],
    )

    assert len(batched_log) < len(singular_log)


# --- absent vs unreadable ----------------------------------------------------

def test_a_malformed_stored_timestamp_fails_closed_rather_than_being_skipped(db):
    """The value is refused, and the error names the offending row.

    Skipping it would understate activity by exactly the records most likely to
    be wrong, with no signal that anything was dropped.

    Migration 042 now makes such a row impossible to insert, so the guard is
    suspended to create one. That is the point: this reader behaviour is defence
    in depth for a future migration that relaxes a guard by name, not the
    primary control.
    """
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    target = corpus[0]
    with unguarded_sort_key_writes(db):
        insert_action_at(
            db, action_id="unreadable", created_at="not-a-time",
            project_id=db.execute(
                "SELECT project_id FROM runs WHERE run_id = ?", (target.run_id,),
            ).fetchone()["project_id"],
            session_id=target.session_id, run_id=target.run_id,
        )
    db.commit()

    with pytest.raises(MalformedActivityTimestampError) as raised:
        last_activity_for(db, scope="run_id", scope_ids=[target.run_id])

    assert "not-a-time" in str(raised.value)
    assert target.run_id in str(raised.value)


def test_the_singular_helper_fails_closed_on_the_same_row(db):
    """The delegation must not soften the batched contract."""
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    target = corpus[0]
    with unguarded_sort_key_writes(db):
        insert_action_at(
            db, action_id="unreadable-single", created_at="",
            project_id=db.execute(
                "SELECT project_id FROM runs WHERE run_id = ?", (target.run_id,),
            ).fetchone()["project_id"],
            session_id=target.session_id, run_id=target.run_id,
        )
    db.commit()

    with pytest.raises(MalformedActivityTimestampError):
        run_last_activity_at(db, target.run_id)


def test_an_absent_nullable_column_is_not_treated_as_unreadable(db):
    """A running Run has no ``completed_at``; that must contribute nothing.

    This is the case an ``ifnull(..., <floor>)`` would conflate with the
    malformed one above.
    """
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    target = corpus[0]
    assert db.execute(
        "SELECT completed_at FROM runs WHERE run_id = ?", (target.run_id,),
    ).fetchone()["completed_at"] is None

    activity = last_activity_for(db, scope="run_id", scope_ids=[target.run_id])

    assert activity[target.run_id] is not None


# --- shape of the result -----------------------------------------------------

def test_an_id_with_no_activity_maps_to_none_rather_than_being_absent(db):
    result = last_activity_for(db, scope="run_id", scope_ids=["no-such-run"])

    assert result == {"no-such-run": None}


def test_no_scope_ids_issues_no_query_at_all(db):
    _result, log = count_queries(
        db, lambda: last_activity_for(db, scope="run_id", scope_ids=()),
    )

    assert log == []


def test_duplicate_ids_are_collapsed_and_answered_once(db):
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    target = corpus[0].run_id

    result = last_activity_for(db, scope="run_id", scope_ids=[target, target, target])

    assert list(result) == [target]


def test_an_unsupported_scope_is_refused(db):
    """Only the two linkage columns that exist on every source table are valid."""
    with pytest.raises(ValueError, match="unsupported activity scope"):
        last_activity_for(db, scope="project_id", scope_ids=["p"])


def test_reading_activity_writes_nothing(db):
    """The derivation is a read; it must leave no row and no audit entry."""
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    before = db.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]

    _result, log = count_queries(
        db,
        lambda: last_activity_for(
            db, scope="session_id", scope_ids=[e.session_id for e in corpus],
        ),
    )

    assert log.of_kind("INSERT") == []
    assert log.of_kind("UPDATE") == []
    assert log.of_kind("DELETE") == []
    assert db.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"] == before
