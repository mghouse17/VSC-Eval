"""Two versioning axes, never one.

`actions.schema_version` ('0.2.0') versions the Phase 0 engine payload
contract. `decisions.schema_version` ('1.0') versions the canonical
domain-model contract. They count different things and are never comparable —
'0.2.0' is not "older than" '1.0'.

New projections say which axis they mean. The three legacy responses that leak
a bare `schema_version` are deliberately preserved, and that decision is pinned
here rather than left to assumption.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.common import CURRENT_SCHEMA_VERSION
from voscus.engine.action_schema import SCHEMA_VERSION as ENGINE_PAYLOAD_SCHEMA_VERSION
from voscus.projection import (
    ACTION_PAYLOAD_SCHEMA_VERSION_FIELD,
    AMBIGUOUS_VERSION_FIELD,
    DOMAIN_SCHEMA_VERSION_FIELD,
    action_payload_version_fields,
    assert_no_ambiguous_version_field,
    domain_version_fields,
)


@pytest.fixture(name="env")
def _env(tmp_path):
    conn = connect_db(str(tmp_path / "axes.db"))
    initialize_db(conn)
    yield conn
    conn.close()


# --- the axes are independent ------------------------------------------------


def test_the_two_constants_are_different_axes():
    assert ENGINE_PAYLOAD_SCHEMA_VERSION == "0.2.0"
    assert CURRENT_SCHEMA_VERSION == "1.0"
    assert ENGINE_PAYLOAD_SCHEMA_VERSION != CURRENT_SCHEMA_VERSION


def test_the_column_defaults_match_their_axes(env):
    """Not a cosmetic assertion: migration 006's own header comment says both
    tables default to '0.2.0', which contradicts its SQL. The SQL is
    authoritative and this pins it."""
    env.execute(
        "INSERT INTO actions (action_id, timestamp, agent_id, action_type, "
        "target_system, target_resource, payload_json) "
        "VALUES ('a1', '2026-01-01T00:00:00+00:00', 'agent-1', 'data_read', "
        "'fs', '/tmp/x', '{}')"
    )
    env.execute(
        "INSERT INTO decisions (decision_id, action_id, decision, "
        "triggered_rules_json, risk_scores_json, blast_radius_json) "
        "VALUES ('d1', 'a1', 'ALLOW', '[]', '{}', '{}')"
    )
    env.commit()
    assert env.execute(
        "SELECT schema_version FROM actions WHERE action_id = 'a1'"
    ).fetchone()[0] == "0.2.0"
    assert env.execute(
        "SELECT schema_version FROM decisions WHERE decision_id = 'd1'"
    ).fetchone()[0] == "1.0"


def test_nothing_in_the_codebase_compares_the_two_axes():
    """A comparison would be meaningless, so it must not appear."""
    suspicious = ("schema_version >", "schema_version <", "schema_version ==  ")
    offenders = []
    for path in Path("src/voscus").rglob("*.py"):
        if "__pycache__" in str(path):
            continue
        text = path.read_text(encoding="utf-8")
        for marker in suspicious:
            if marker in text:
                offenders.append(f"{path}: {marker}")
    assert offenders == [], offenders


# --- the projection contract -------------------------------------------------


def test_each_helper_emits_its_explicit_public_name():
    assert action_payload_version_fields({"schema_version": "0.2.0"}) == {
        ACTION_PAYLOAD_SCHEMA_VERSION_FIELD: "0.2.0"
    }
    assert domain_version_fields({"schema_version": "1.0"}) == {
        DOMAIN_SCHEMA_VERSION_FIELD: "1.0"
    }


def test_neither_helper_emits_the_ambiguous_name():
    for projected in (
        action_payload_version_fields({"schema_version": "0.2.0"}),
        domain_version_fields({"schema_version": "1.0"}),
    ):
        assert AMBIGUOUS_VERSION_FIELD not in projected
        assert_no_ambiguous_version_field(projected)


def test_an_absent_version_projects_nothing():
    """So a caller can splat unconditionally without a null-valued key."""
    assert action_payload_version_fields({}) == {}
    assert domain_version_fields({"schema_version": None}) == {}


def test_the_guard_rejects_a_bare_version_field():
    with pytest.raises(ValueError, match="does not say which versioning axis"):
        assert_no_ambiguous_version_field({"schema_version": "1.0", "id": "x"})


def test_a_projection_carrying_both_axes_stays_unambiguous():
    """The case the naming exists for: one body, both axes, no collision."""
    payload = {
        "action_id": "a1",
        **action_payload_version_fields({"schema_version": "0.2.0"}),
        **domain_version_fields({"schema_version": "1.0"}),
    }
    assert_no_ambiguous_version_field(payload)
    assert payload[ACTION_PAYLOAD_SCHEMA_VERSION_FIELD] == "0.2.0"
    assert payload[DOMAIN_SCHEMA_VERSION_FIELD] == "1.0"
    # And the two never collapse onto one key.
    assert len({ACTION_PAYLOAD_SCHEMA_VERSION_FIELD, DOMAIN_SCHEMA_VERSION_FIELD}) == 2


# --- legacy surfaces are preserved, deliberately -----------------------------


def test_domain_to_dict_still_emits_the_bare_field():
    """Pinning the compatibility decision, not endorsing the name.

    The three responses that spread `to_dict()` (approvals detail, approval
    resolution, executions) each expose only ONE axis, so they are unambiguous
    in context. Removing an undocumented field the SDK silently preserves in
    `raw` would break consumers we cannot enumerate — so it stays, and a
    regression that quietly dropped it should fail here.
    """
    from tests.factories_domain_model import make_canonical_action, make_execution

    assert make_canonical_action().to_dict()[AMBIGUOUS_VERSION_FIELD] == "1.0"
    assert make_execution().to_dict()[AMBIGUOUS_VERSION_FIELD] == "1.0"
