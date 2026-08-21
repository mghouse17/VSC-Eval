"""`Action.initiated_by`: origin category, one authority, every surface aligned.

Three separate claims are pinned here:

* **origin is not identity** — `initiated_by` says *what kind of system* started
  an Action; `ActorRef` says *who*. Both stored, neither derived;
* **one authority** — `actions.initiated_by` is authoritative and the
  `action_recorded` copy is a snapshot; disagreement is corruption, not a
  preference to resolve;
* **every surface moves together** — dataclass, JSON Schema, and the
  domain-model §7 field table cannot drift apart.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest

from tests.factories import make_action, make_policy_set
from tests.factories_domain_model import make_canonical_action
from voscus.db import domain_store as ds
from voscus.db.service import DatabaseService
from voscus.db.store import DatabaseError, connect_db, initialize_db, record_action
from voscus.domain_model.action import Action
from voscus.domain_model.enums import ActionOrigin
from voscus.engine.orchestrator import evaluate_action

_SCHEMA = Path("schemas/v1/action.schema.json")
_DOMAIN_MODEL_DOC = Path("docs/domain-model.md")


@pytest.fixture(name="env")
def _env(tmp_path):
    conn = connect_db(str(tmp_path / "origin.db"))
    initialize_db(conn)
    yield conn
    conn.close()


def _persist(db, *, request_id, initiated_by=None):
    action = make_action(id=uuid4(), agent_id="agent-1")
    action_id, _decision_id, _ = db.persist_evaluation(
        action, evaluate_action(action=action, policy_set=make_policy_set()),
        request_id, initiated_by=initiated_by,
    )
    return action_id


def _column(conn, action_id):
    return conn.execute(
        "SELECT initiated_by FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()[0]


def _snapshot_row(conn, action_id):
    return conn.execute(
        "SELECT audit_id, metadata_json FROM audit_log "
        "WHERE action_id = ? AND event_type = 'action_recorded'",
        (action_id,),
    ).fetchone()


# --- vocabulary --------------------------------------------------------------


def test_the_vocabulary_is_exactly_the_ratified_six():
    assert [o.value for o in ActionOrigin] == [
        "agent", "operator", "policy_system",
        "recovery_system", "connector", "external_api",
    ]


@pytest.mark.parametrize("origin", [o.value for o in ActionOrigin])
def test_every_ratified_value_is_accepted(origin):
    assert make_canonical_action(initiated_by=origin).initiated_by is ActionOrigin(origin)


@pytest.mark.parametrize("bad", ["agent-1", "AGENT", "sdk", "system", ""])
def test_an_unratified_value_is_rejected(bad):
    """Including `system` — an ActorType value, not an origin."""
    with pytest.raises(Exception):
        make_canonical_action(initiated_by=bad)


def test_the_database_also_refuses_an_unratified_value(env):
    """The store is authoritative; there is no reason for it to accept text."""
    db = DatabaseService(env)
    action_id = _persist(db, request_id="db-vocab")
    with pytest.raises(sqlite3.IntegrityError):
        with env:
            env.execute(
                "UPDATE actions SET initiated_by = 'nonsense' WHERE action_id = ?",
                (action_id,),
            )


# --- origin is not identity --------------------------------------------------


def test_origin_and_actor_identity_are_separate_fields():
    action = make_canonical_action(initiated_by=ActionOrigin.AGENT)
    assert action.initiated_by is ActionOrigin.AGENT
    assert action.actor.actor_id and action.actor.actor_id != "agent"
    # The id never leaks into the origin field, and vice versa.
    assert action.to_dict()["initiated_by"] == "agent"
    assert action.to_dict()["actor"]["actor_id"] == action.actor.actor_id


def test_an_actor_id_is_not_a_valid_origin():
    """The collapse this vocabulary exists to prevent."""
    with pytest.raises(Exception):
        make_canonical_action(initiated_by="agent-123")


def test_run_and_action_initiated_by_are_different_concepts(env):
    """Same name, different meaning — and both correct at once.

    `Run.initiated_by` is an actor id (`start_run` passes the authenticated
    agent); `Action.initiated_by` is an origin category. Nothing copies one
    into the other.
    """
    from tests.project_provisioning import provision_project
    from voscus.db.lifecycle_service import SessionRunLifecycleService

    provision_project(env, project_key="both", agent_ids=("agent-1",))
    lifecycle = SessionRunLifecycleService(env)
    with env:
        session, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="both", agent_name="agent",
            metadata={}, operation_key="both-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id="agent-1", project_scope="both",
            objective="work", metadata={}, operation_key="both-run",
        )
    assert run.initiated_by == "agent-1"          # an actor id
    action = make_canonical_action(initiated_by=ActionOrigin.AGENT)
    assert action.initiated_by is ActionOrigin.AGENT   # an origin category
    assert run.initiated_by != action.initiated_by.value


def test_no_code_path_copies_run_initiated_by_into_an_action():
    """A grep-level guard: the two must never be assigned across."""
    suspicious = re.compile(
        r"initiated_by\s*=\s*(run|self\._run|run_row|session_row)\b|"
        r"initiated_by\s*=\s*\w*\.initiated_by"
    )
    offenders = []
    for path in Path("src/voscus").rglob("*.py"):
        if "__pycache__" in str(path):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if suspicious.search(line):
                offenders.append(f"{path}:{number}: {line.strip()}")
    assert offenders == [], offenders


# --- schema and documentation drift ------------------------------------------


def test_the_json_schema_carries_the_field_optionally():
    schema = json.loads(_SCHEMA.read_text(encoding="utf-8"))
    assert "initiated_by" in schema["properties"]
    assert "initiated_by" not in schema["required"], "additive fields are never required"
    entry = schema["properties"]["initiated_by"]
    # to_dict() always emits the key, so null must be a member of the enum —
    # a nullable type alone would still fail validation.
    assert None in entry["enum"]
    assert set(entry["enum"]) - {None} == {o.value for o in ActionOrigin}


def _section_seven_field_names() -> set[str]:
    """Backticked field names from the §7 Action **field table** only.

    Narrow on purpose: §7 also contains a disambiguation table whose first
    column holds prose and qualified names. Scoping to the region between
    "### Field table" and the next heading keeps unrelated doc edits from
    making this test flaky, while still failing if a field is added to the
    dataclass and not documented.
    """
    text = _DOMAIN_MODEL_DOC.read_text(encoding="utf-8")
    section = text[text.index("## 7. Action"):text.index("## 8. Project")]
    start = section.index("### Field table")
    rest = section[start + len("### Field table"):]
    table = rest[:rest.index("###")] if "###" in rest else rest
    rows = [line for line in table.splitlines() if line.startswith("| `")]
    return {re.match(r"\|\s*`([^`]+)`", row).group(1) for row in rows}


def test_the_domain_model_field_table_matches_the_dataclass():
    """The doc is a surface too, and nothing guarded it before.

    §2's additive-change policy requires this document, the JSON Schema, and
    the drift tests to move in the same change. Two of the three were already
    machine-checked; this closes the third.
    """
    documented = _section_seven_field_names()
    declared = set(Action.__dataclass_fields__)
    assert documented == declared, (
        f"documented-only={sorted(documented - declared)}, "
        f"undocumented={sorted(declared - documented)}"
    )


def test_the_field_table_documents_the_origin_vocabulary_somewhere():
    text = _DOMAIN_MODEL_DOC.read_text(encoding="utf-8")
    for value in (o.value for o in ActionOrigin):
        assert f"`{value}`" in text, value


# --- backward compatibility --------------------------------------------------


def test_an_action_dict_without_the_key_still_deserializes():
    """The `from_dict` required-set is derived by subtraction, so an omitted
    exemption would have made this field mandatory and broken every stored
    Action."""
    payload = make_canonical_action().to_dict()
    del payload["initiated_by"]
    assert Action.from_dict(payload).initiated_by is None


def test_a_value_round_trips():
    action = make_canonical_action(initiated_by=ActionOrigin.RECOVERY_SYSTEM)
    assert Action.from_dict(action.to_dict()).initiated_by is ActionOrigin.RECOVERY_SYSTEM


def test_the_default_is_none():
    assert make_canonical_action().initiated_by is None


# --- persistence: two layers, two tests --------------------------------------


def test_record_action_writes_the_column(env):
    """The low-level writer, on its own.

    `record_action` is a bare INSERT that appends no audit event, so this test
    deliberately does not read through `load_canonical_action` — audit evidence
    is not this layer's job, and asserting on it here would demand a snapshot
    nothing wrote.
    """
    action = make_action(id=uuid4(), agent_id="agent-1")
    with env:
        action_id = record_action(env, action, initiated_by="connector")
    assert _column(env, action_id) == "connector"


def test_record_action_without_an_origin_stays_null(env):
    action = make_action(id=uuid4(), agent_id="agent-1")
    with env:
        action_id = record_action(env, action)
    assert _column(env, action_id) is None


def test_the_full_chain_preserves_the_origin(env):
    """persist_evaluation is the layer that can satisfy the truth table.

    Column, audit snapshot, and canonical load must all agree — a dataclass
    round-trip proves none of this, and would have passed against a writer that
    never populated the column at all.
    """
    db = DatabaseService(env)
    action_id = _persist(db, request_id="chain", initiated_by="connector")
    env.commit()

    assert _column(env, action_id) == "connector"
    snapshot = json.loads(_snapshot_row(env, action_id)["metadata_json"])
    assert snapshot["initiated_by"] == "connector"
    assert ds.load_canonical_action(env, action_id).initiated_by is ActionOrigin.CONNECTOR


def test_the_full_chain_preserves_absence(env):
    db = DatabaseService(env)
    action_id = _persist(db, request_id="chain-none")
    env.commit()
    assert _column(env, action_id) is None
    assert ds.load_canonical_action(env, action_id).initiated_by is None


# --- one authority (D5b truth table) -----------------------------------------


def _corrupt_column(conn, action_id, value):
    with conn:
        conn.execute(
            "UPDATE actions SET initiated_by = ? WHERE action_id = ?", (value, action_id)
        )


def _corrupt_snapshot(conn, action_id, *, value, drop=False):
    row = _snapshot_row(conn, action_id)
    metadata = json.loads(row["metadata_json"])
    if drop:
        metadata.pop("initiated_by", None)
    else:
        metadata["initiated_by"] = value
    # audit_log is append-only by trigger, so rewrite via a temporary bypass.
    conn.execute("DROP TRIGGER prevent_audit_log_update")
    try:
        with conn:
            conn.execute(
                "UPDATE audit_log SET metadata_json = ? WHERE audit_id = ?",
                (json.dumps(metadata), row["audit_id"]),
            )
    finally:
        conn.execute(
            "CREATE TRIGGER prevent_audit_log_update BEFORE UPDATE ON audit_log "
            "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
        )


def test_both_absent_is_valid(env):
    db = DatabaseService(env)
    action_id = _persist(db, request_id="row1")
    env.commit()
    _corrupt_snapshot(env, action_id, value=None, drop=True)
    assert ds.load_canonical_action(env, action_id).initiated_by is None


def test_an_explicit_null_snapshot_equals_an_absent_one(env):
    """Serialization choices must not manufacture a mismatch."""
    db = DatabaseService(env)
    action_id = _persist(db, request_id="row1b")
    env.commit()
    _corrupt_snapshot(env, action_id, value=None)
    assert ds.load_canonical_action(env, action_id).initiated_by is None


def test_both_present_and_equal_is_valid(env):
    db = DatabaseService(env)
    action_id = _persist(db, request_id="row2", initiated_by="operator")
    env.commit()
    assert ds.load_canonical_action(env, action_id).initiated_by is ActionOrigin.OPERATOR


def test_differing_values_are_an_integrity_failure(env):
    db = DatabaseService(env)
    action_id = _persist(db, request_id="row3", initiated_by="connector")
    env.commit()
    _corrupt_snapshot(env, action_id, value="operator")
    with pytest.raises(DatabaseError, match="provenance disagrees"):
        ds.load_canonical_action(env, action_id)


def test_a_column_value_with_no_snapshot_is_an_integrity_failure(env):
    """After 035 ships, one-sided is corruption too.

    This is the shape a partial writer regression produces, and the one most
    easily mistaken for legacy compatibility.
    """
    db = DatabaseService(env)
    action_id = _persist(db, request_id="row4", initiated_by="connector")
    env.commit()
    _corrupt_snapshot(env, action_id, value=None, drop=True)
    with pytest.raises(DatabaseError, match="provenance disagrees"):
        ds.load_canonical_action(env, action_id)


def test_a_snapshot_with_no_column_value_is_an_integrity_failure(env):
    """The mirror case: a partial auditor regression."""
    db = DatabaseService(env)
    action_id = _persist(db, request_id="row5")
    env.commit()
    _corrupt_snapshot(env, action_id, value="connector")
    with pytest.raises(DatabaseError, match="provenance disagrees"):
        ds.load_canonical_action(env, action_id)


def test_a_failure_between_the_two_writes_leaves_neither(monkeypatch, env):
    """Provenance cannot diverge across two durability boundaries.

    Both writes share persist_evaluation's transaction, so a fault between them
    must roll back the Action entirely rather than leaving a one-sided value.
    """
    db = DatabaseService(env)
    before = env.execute("SELECT COUNT(*) FROM actions").fetchone()[0]

    real = ds.__dict__.get("append_audit_event")
    assert real is None or True  # the patch target is store's symbol in service

    def boom(*_args, **kwargs):
        if kwargs.get("event_type") == "action_recorded":
            raise RuntimeError("injected audit failure")
        return None

    monkeypatch.setattr("voscus.db.service.append_audit_event", boom)
    with pytest.raises(RuntimeError):
        _persist(db, request_id="atomic", initiated_by="connector")

    assert env.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == before
    assert env.execute(
        "SELECT COUNT(*) FROM actions WHERE initiated_by IS NOT NULL"
    ).fetchone()[0] == 0
