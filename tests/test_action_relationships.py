"""PARENT_OF is the sole authoritative Action-parent representation.

`action_relationships` is the only place Action parentage exists. Every claim in
docs/phase2-scope.md 10.5 is pinned here, and each enforcement layer is tested
where only that layer can be responsible:

    repository   authorization, typed errors, duplicate semantics
    FKs          the referenced Project and Actions exist
    CHECK/UNIQUE self-parent, duplicate edge
    partial idx  one parent per child
    triggers     membership and acyclicity, against direct SQL
    append-only  history cannot be rewritten
"""

from __future__ import annotations

import json
import sqlite3
from uuid import uuid4

import inspect

import pytest

from tests.query_count_support import count_queries

from tests.factories import make_action, make_policy_set
from tests.project_provisioning import provision_project
from voscus.db import action_relationships as rel
from voscus.db import domain_store as ds
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.errors import (
    RelationshipConflictError,
    RelationshipCycleError,
    RelationshipMembershipError,
    RelationshipMultiplicityError,
)
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.orchestrator import evaluate_action


@pytest.fixture(name="env")
def _env(tmp_path):
    conn = connect_db(str(tmp_path / "relationships.db"))
    initialize_db(conn)
    yield conn
    conn.close()


def _tree(conn, *, key, agent="agent-1"):
    provision_project(conn, project_key=key, agent_ids=(agent,))
    lifecycle = SessionRunLifecycleService(conn)
    with conn:
        session, _ = lifecycle.start_session(
            agent_id=agent, project_scope=key, agent_name="agent",
            metadata={}, operation_key=f"{key}-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id=agent, project_scope=key,
            objective="work", metadata={}, operation_key=f"{key}-run",
        )
    return session, run


def _linked_action(conn, db, session, run, *, request_id):
    """An Action fully linked into the given Project/Session/Run."""
    action = make_action(id=uuid4(), agent_id="agent-1")
    action_id, _decision_id, _ = db.persist_evaluation(
        action, evaluate_action(action=action, policy_set=make_policy_set()), request_id,
    )
    with conn:
        ds.link_action_hierarchy(
            conn, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    return action_id


def _standalone_action(db, *, request_id):
    action = make_action(id=uuid4(), agent_id="agent-1")
    action_id, _d, _ = db.persist_evaluation(
        action, evaluate_action(action=action, policy_set=make_policy_set()), request_id,
    )
    return action_id


def _direct(conn, sql, params):
    with conn:
        conn.execute(sql, params)


# --- parent source of truth --------------------------------------------------


def test_actions_has_no_parent_action_id_column(env):
    """An architectural invariant, not an omission.

    A denormalized parent pointer would be a second truth with no tiebreaker.
    `test_db_schema.py` uses only subset assertions, which would not notice a
    column being added, so absence gets its own guard — future readers may
    otherwise "optimize" the graph into a duplicate.
    """
    columns = {row["name"] for row in env.execute("PRAGMA table_info(actions)").fetchall()}
    assert "parent_action_id" not in columns
    assert "parent_id" not in columns


def test_parentage_lives_only_in_the_edge_table(env):
    """Recording an edge must not touch the Action row at all."""
    db = DatabaseService(env)
    session, run = _tree(env, key="truth")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    before = dict(env.execute(
        "SELECT * FROM actions WHERE action_id = ?", (child,)
    ).fetchone())

    rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )

    after = dict(env.execute(
        "SELECT * FROM actions WHERE action_id = ?", (child,)
    ).fetchone())
    assert after == before, "the Action row is not where parentage lives"
    assert rel.parent_of(env, child, project_id=session.project_id) == parent
    assert rel.children_of(env, parent, project_id=session.project_id) == [child]


def test_parent_lookup_survives_deleting_nothing_but_the_edge_table(env):
    """The edge table is the only source; nothing else can answer.

    A hypothetical future cache would be rebuildable from here, never consulted
    — so the authoritative answer must come from this table alone.
    """
    db = DatabaseService(env)
    session, run = _tree(env, key="only")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )
    rows = env.execute(
        "SELECT COUNT(*) FROM action_relationships WHERE to_action_id = ?", (child,)
    ).fetchone()[0]
    assert rows == 1
    # No other table records the relationship.
    for table in ("actions", "decisions", "executions", "runs", "sessions"):
        columns = {r["name"] for r in env.execute(
            f"PRAGMA table_info({table})"  # nosec B608 - fixed names
        ).fetchall()}
        assert not {"parent_action_id", "from_action_id", "to_action_id"} & columns, table


# --- repository semantics ----------------------------------------------------


def test_a_valid_edge_is_recorded(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="valid")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    relationship_id, created = rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
        evidence={"why": "planner"},
    )
    assert created
    row = rel.relationship_row(env, relationship_id)
    assert (row["from_action_id"], row["to_action_id"]) == (parent, child)
    assert row["relationship_type"] == "PARENT_OF"


def test_self_parent_is_refused(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="self")
    action_id = _linked_action(env, db, session, run, request_id="a")
    with pytest.raises(RelationshipMembershipError):
        rel.record_parent_of(
            env, parent_id=action_id, child_id=action_id,
            project_id=session.project_id, created_by="agent-1",
        )
    assert rel.parent_of(env, action_id, project_id=session.project_id) is None


def test_cross_project_edge_is_refused(env):
    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="proj-a")
    session_b, run_b = _tree(env, key="proj-b")
    parent = _linked_action(env, db, session_a, run_a, request_id="p")
    child = _linked_action(env, db, session_b, run_b, request_id="c")
    with pytest.raises(RelationshipMembershipError):
        rel.record_parent_of(
            env, parent_id=parent, child_id=child,
            project_id=session_a.project_id, created_by="agent-1",
        )
    # Scoped to the child's OWN Project: the edge was refused, so no parent
    # exists in either Project.
    assert rel.parent_of(env, child, project_id=session_b.project_id) is None


def test_a_standalone_action_cannot_participate(env):
    """Contract, not an accident of `project_id NOT NULL`.

    That column scopes the relationship row; it proves nothing about what the
    referenced Actions belong to. The membership check is what excludes them.
    """
    db = DatabaseService(env)
    session, run = _tree(env, key="standalone")
    linked = _linked_action(env, db, session, run, request_id="linked")
    loose = _standalone_action(db, request_id="loose")
    for parent, child in ((loose, linked), (linked, loose)):
        with pytest.raises(RelationshipMembershipError, match="standalone"):
            rel.record_parent_of(
                env, parent_id=parent, child_id=child,
                project_id=session.project_id, created_by="agent-1",
            )
    assert rel.parent_of(env, linked, project_id=session.project_id) is None


def test_a_child_may_not_gain_a_second_parent(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="multi")
    first = _linked_action(env, db, session, run, request_id="p1")
    second = _linked_action(env, db, session, run, request_id="p2")
    child = _linked_action(env, db, session, run, request_id="c")
    rel.record_parent_of(
        env, parent_id=first, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )
    with pytest.raises(RelationshipMultiplicityError):
        rel.record_parent_of(
            env, parent_id=second, child_id=child,
            project_id=session.project_id, created_by="agent-1",
        )
    assert rel.parent_of(env, child, project_id=session.project_id) == first, "the original parent must be intact"


@pytest.mark.parametrize("depth", [2, 3])
def test_a_cycle_is_refused_at_any_depth(env, depth):
    """A→B→A and A→B→C→A alike."""
    db = DatabaseService(env)
    session, run = _tree(env, key=f"cycle-{depth}")
    chain = [
        _linked_action(env, db, session, run, request_id=f"n{i}") for i in range(depth)
    ]
    for parent, child in zip(chain, chain[1:]):
        rel.record_parent_of(
            env, parent_id=parent, child_id=child,
            project_id=session.project_id, created_by="agent-1",
        )
    before = [rel.parent_of(env, node, project_id=session.project_id) for node in chain]
    with pytest.raises(RelationshipCycleError):
        rel.record_parent_of(
            env, parent_id=chain[-1], child_id=chain[0],
            project_id=session.project_id, created_by="agent-1",
        )
    assert [rel.parent_of(env, node, project_id=session.project_id) for node in chain] == before


def test_queryable_from_both_directions(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="both-ways")
    parent = _linked_action(env, db, session, run, request_id="p")
    kids = [_linked_action(env, db, session, run, request_id=f"c{i}") for i in range(3)]
    for child in kids:
        rel.record_parent_of(
            env, parent_id=parent, child_id=child,
            project_id=session.project_id, created_by="agent-1",
        )
    assert sorted(rel.children_of(env, parent, project_id=session.project_id)) == sorted(kids)
    assert {rel.parent_of(env, child, project_id=session.project_id) for child in kids} == {parent}


# --- duplicate semantics (D1d) ----------------------------------------------


def test_an_identical_reassertion_is_an_idempotent_replay(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="replay")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    kwargs = dict(
        parent_id=parent, child_id=child, project_id=session.project_id,
        created_by="agent-1", evidence={"a": 1, "b": 2},
    )
    first_id, created = rel.record_parent_of(env, **kwargs)
    assert created
    second_id, created_again = rel.record_parent_of(env, **kwargs)
    assert second_id == first_id and created_again is False
    assert env.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'action_relationship_recorded'"
    ).fetchone()[0] == 1, "a replay must not duplicate ordering evidence"


def test_canonically_equal_evidence_is_a_replay_not_a_conflict(env):
    """Key order is a serialization artifact, never a different assertion."""
    db = DatabaseService(env)
    session, run = _tree(env, key="canonical")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    base = dict(
        parent_id=parent, child_id=child, project_id=session.project_id,
        created_by="agent-1",
    )
    first_id, _ = rel.record_parent_of(env, evidence={"a": 1, "b": 2}, **base)
    same_id, created = rel.record_parent_of(env, evidence={"b": 2, "a": 1}, **base)
    assert same_id == first_id and created is False


@pytest.mark.parametrize("changed", [
    {"evidence": {"a": 99}},
    {"created_by": "someone-else"},
])
def test_a_materially_different_reassertion_conflicts(env, changed):
    """Same edge, different provenance: a conflict, never a silent overwrite."""
    db = DatabaseService(env)
    session, run = _tree(env, key="conflict")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    base = dict(
        parent_id=parent, child_id=child, project_id=session.project_id,
        created_by="agent-1", evidence={"a": 1},
    )
    relationship_id, _ = rel.record_parent_of(env, **base)
    stored = dict(rel.relationship_row(env, relationship_id))

    with pytest.raises(RelationshipConflictError):
        rel.record_parent_of(env, **{**base, **changed})

    assert dict(rel.relationship_row(env, relationship_id)) == stored
    assert env.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'action_relationship_recorded'"
    ).fetchone()[0] == 1


# --- database backstops, bypassing the repository entirely -------------------


def test_direct_sql_cannot_write_a_cross_project_edge(env):
    """Every FK satisfied, the membership a lie."""
    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="direct-a")
    session_b, run_b = _tree(env, key="direct-b")
    parent = _linked_action(env, db, session_a, run_a, request_id="p")
    child = _linked_action(env, db, session_b, run_b, request_id="c")
    with pytest.raises(sqlite3.IntegrityError, match="fully linked"):
        _direct(env, """INSERT INTO action_relationships (
                    relationship_id, project_id, from_action_id, to_action_id,
                    relationship_type, created_by)
                VALUES (?, ?, ?, ?, 'PARENT_OF', 'direct')""",
                (str(uuid4()), session_a.project_id, parent, child))


def test_direct_sql_cannot_reference_a_standalone_action(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="direct-standalone")
    linked = _linked_action(env, db, session, run, request_id="linked")
    loose = _standalone_action(db, request_id="loose")
    with pytest.raises(sqlite3.IntegrityError, match="fully linked"):
        _direct(env, """INSERT INTO action_relationships (
                    relationship_id, project_id, from_action_id, to_action_id,
                    relationship_type, created_by)
                VALUES (?, ?, ?, ?, 'PARENT_OF', 'direct')""",
                (str(uuid4()), session.project_id, loose, linked))


def test_direct_sql_cannot_close_a_cycle(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="direct-cycle")
    a = _linked_action(env, db, session, run, request_id="a")
    b = _linked_action(env, db, session, run, request_id="b")
    rel.record_parent_of(
        env, parent_id=a, child_id=b,
        project_id=session.project_id, created_by="agent-1",
    )
    with pytest.raises(sqlite3.IntegrityError, match="cycle"):
        _direct(env, """INSERT INTO action_relationships (
                    relationship_id, project_id, from_action_id, to_action_id,
                    relationship_type, created_by)
                VALUES (?, ?, ?, ?, 'PARENT_OF', 'direct')""",
                (str(uuid4()), session.project_id, b, a))
    assert rel.parent_of(env, a, project_id=session.project_id) is None


def test_relationships_are_append_only(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="append-only")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    relationship_id, _ = rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        _direct(env, "UPDATE action_relationships SET created_by = 'x' WHERE relationship_id = ?",
                (relationship_id,))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        _direct(env, "DELETE FROM action_relationships WHERE relationship_id = ?",
                (relationship_id,))
    assert rel.parent_of(env, child, project_id=session.project_id) == parent


def test_only_parent_of_is_admitted_for_now(env):
    """The other six types are their own chunk; the CHECK says so."""
    db = DatabaseService(env)
    session, run = _tree(env, key="one-type")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    with pytest.raises(sqlite3.IntegrityError):
        _direct(env, """INSERT INTO action_relationships (
                    relationship_id, project_id, from_action_id, to_action_id,
                    relationship_type, created_by)
                VALUES (?, ?, ?, ?, 'RETRY_OF', 'direct')""",
                (str(uuid4()), session.project_id, parent, child))


# --- audit ordering (D1c) ----------------------------------------------------


def test_a_relationship_takes_a_position_in_the_canonical_ordering(env):
    """Why this needs an event when hierarchy linkage does not.

    Hierarchy linkage is always committed with `action_recorded`, so that event
    already fixes its place. A causal edge can be asserted long after both
    Actions exist, so without its own event it would have no position at all —
    and timeline/replay reconstruct ordering from audit_log.
    """
    db = DatabaseService(env)
    session, run = _tree(env, key="ordering")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    relationship_id, _ = rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )
    row = env.execute(
        "SELECT rowid, action_id, metadata_json FROM audit_log "
        "WHERE event_type = 'action_relationship_recorded'"
    ).fetchone()
    assert row["action_id"] == child, "the child is the Action gaining a parent"
    metadata = json.loads(row["metadata_json"])
    assert metadata["from_action_id"] == parent
    assert metadata["to_action_id"] == child
    assert metadata["relationship_id"] == relationship_id
    assert metadata["relationship_type"] == "PARENT_OF"

    latest_action_recorded = env.execute(
        "SELECT MAX(rowid) FROM audit_log WHERE event_type = 'action_recorded'"
    ).fetchone()[0]
    assert row["rowid"] > latest_action_recorded, "the edge is asserted after both Actions"
    assert verify_audit_chain(env).valid is True


def test_a_failed_audit_append_takes_the_relationship_with_it(monkeypatch, env):
    """The failure direction — the success tests would pass without it.

    An implementation that committed the edge and then appended would satisfy
    every other test here while leaving an authoritative PARENT_OF edge with no
    position in the canonical ordering, which is exactly what D1c forbids.
    """
    db = DatabaseService(env)
    session, run = _tree(env, key="atomic")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")

    def boom(*_args, **_kwargs):
        raise RuntimeError("injected audit failure")

    monkeypatch.setattr("voscus.db.action_relationships.append_audit_event", boom)
    with pytest.raises(RuntimeError):
        rel.record_parent_of(
            env, parent_id=parent, child_id=child,
            project_id=session.project_id, created_by="agent-1",
        )

    assert env.execute("SELECT COUNT(*) FROM action_relationships").fetchone()[0] == 0
    assert env.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'action_relationship_recorded'"
    ).fetchone()[0] == 0
    assert rel.parent_of(env, child, project_id=session.project_id) is None
    assert verify_audit_chain(env).valid is True


# ---------------------------------------------------------------------------
# Project scope and batching (Chunk C).
#
# Migration 035's triggers already guarantee both endpoints of an edge belong to
# the edge's Project, so an unscoped read returns the right answer TODAY. The
# scope is required anyway: a guarantee that lives only in a trigger is one
# schema relaxation away from a cross-Project leak, with nothing in the query's
# signature to show the caller ever considered it.
# ---------------------------------------------------------------------------


def test_every_public_relationship_read_requires_a_project_scope():
    """Structural, so a new unscoped public read cannot be added quietly."""
    scoped = {"parent_of", "children_of", "parents_for", "record_parent_of"}
    missing = []
    for name in scoped:
        parameters = set(inspect.signature(getattr(rel, name)).parameters)
        if "project_id" not in parameters:
            missing.append(name)

    assert missing == [], f"unscoped relationship reads: {missing}"


def test_no_new_public_relationship_read_escapes_the_scope_rule():
    """``__all__`` is the public surface; every read in it must be scoped.

    ``relationship_row`` is exempt: it fetches one immutable row by its own
    primary key for inspection, and carries no traversal.
    """
    exempt = {"PARENT_OF", "relationship_row"}
    unscoped = [
        name for name in rel.__all__
        if name not in exempt
        and inspect.isfunction(getattr(rel, name))
        and "project_id" not in inspect.signature(getattr(rel, name)).parameters
    ]

    assert unscoped == []


def test_a_parent_lookup_scoped_to_another_project_finds_nothing(env):
    """The scope is applied, not merely accepted."""
    db = DatabaseService(env)
    session, run = _tree(env, key="scoped-a")
    other, _other_run = _tree(env, key="scoped-b")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )

    assert rel.parent_of(env, child, project_id=session.project_id) == parent
    assert rel.parent_of(env, child, project_id=other.project_id) is None


def test_a_children_lookup_scoped_to_another_project_finds_nothing(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="scoped-c")
    other, _other_run = _tree(env, key="scoped-d")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )

    assert rel.children_of(env, parent, project_id=session.project_id) == [child]
    assert rel.children_of(env, parent, project_id=other.project_id) == []


def test_the_batched_lookup_agrees_with_the_singular_one(env):
    """One derivation, two entry points -- they must not drift apart."""
    db = DatabaseService(env)
    session, run = _tree(env, key="batch")
    parent = _linked_action(env, db, session, run, request_id="p")
    kids = [_linked_action(env, db, session, run, request_id=f"c{i}") for i in range(4)]
    for child in kids:
        rel.record_parent_of(
            env, parent_id=parent, child_id=child,
            project_id=session.project_id, created_by="agent-1",
        )
    ids = [parent, *kids]

    batched = rel.parents_for(env, ids, project_id=session.project_id)

    assert batched == {
        action_id: rel.parent_of(env, action_id, project_id=session.project_id)
        for action_id in ids
    }


def test_the_batched_lookup_is_one_query_however_many_actions(env):
    """The N+1 this exists to prevent, asserted as invariance."""
    db = DatabaseService(env)
    session, run = _tree(env, key="batch-cost")
    parent = _linked_action(env, db, session, run, request_id="p")
    kids = [_linked_action(env, db, session, run, request_id=f"c{i}") for i in range(6)]
    for child in kids:
        rel.record_parent_of(
            env, parent_id=parent, child_id=child,
            project_id=session.project_id, created_by="agent-1",
        )

    _one, one_log = count_queries(
        env, lambda: rel.parents_for(env, kids[:1], project_id=session.project_id),
    )
    _many, many_log = count_queries(
        env, lambda: rel.parents_for(env, kids, project_id=session.project_id),
    )

    assert len(one_log) == len(many_log) == 1


def test_a_root_action_maps_to_none_rather_than_being_absent(env):
    """A root Action is the common case; the caller should not have to guess."""
    db = DatabaseService(env)
    session, run = _tree(env, key="root")
    orphan = _linked_action(env, db, session, run, request_id="root")

    assert rel.parents_for(env, [orphan], project_id=session.project_id) == {orphan: None}


def test_the_batched_lookup_issues_no_query_for_no_actions(env):
    _result, log = count_queries(env, lambda: rel.parents_for(env, [], project_id="p"))

    assert log == []


def test_the_batched_lookup_is_project_scoped(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="batch-scope")
    other, _other_run = _tree(env, key="batch-scope-other")
    parent = _linked_action(env, db, session, run, request_id="p")
    child = _linked_action(env, db, session, run, request_id="c")
    rel.record_parent_of(
        env, parent_id=parent, child_id=child,
        project_id=session.project_id, created_by="agent-1",
    )

    assert rel.parents_for(
        env, [child], project_id=other.project_id,
    ) == {child: None}
