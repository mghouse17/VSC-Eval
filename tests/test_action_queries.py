"""Action listings: scope, Decision cardinality, risk bands, and bounded cost.

The subtle part is that **an Action has one or more Decisions**. Every
re-evaluation appends one, and there is no unique constraint saying otherwise, so
a read model carrying "the Decision" would pick one nondeterministically. This
one carries them all, ordered, and the `decision`/`risk_level` filters use
`EXISTS` semantics — they select *which Actions*, never which of an Action's
Decisions are shown.

Malformed stored risk gets its own section, because the behaviour is
deliberately asymmetric and would otherwise look like a bug: an Action whose only
Decision carries unreadable risk is silently **omitted from a filtered result**
(the SQL guard yields NULL, matching no band) but **fails on an unfiltered read**
(the projection validates every Decision it renders). The filtered path never had
to show it; the unfiltered path must not pretend it is fine.
"""

from __future__ import annotations

import json

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from tests.project_provisioning import provision_for_app
from tests.query_count_support import assert_query_count_is_independent_of_page_size
from voscus.app import create_app
from voscus.config import Config
from voscus.db.action_relationships import record_parent_of
from voscus.domain.risk import InvalidStoredRiskError
from voscus.domain_model.decision import risk_level_for_score


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


def _agent(key="key-1", project="alpha", operation_key=None):
    headers = {"X-Voscus-API-Key": key, "X-Voscus-Project-Key": project}
    if operation_key:
        headers["Idempotency-Key"] = operation_key
    return headers


def _admin():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    provision_for_app(app, project_key="alpha", agent_ids=("agent-1", "agent-2"))
    provision_for_app(app, project_key="beta", agent_ids=("agent-1",))
    return app


def _conn(app):
    return app.config["VOSCUS_DB_SERVICE"].connection


def _project_id(app, project_key="alpha"):
    return _conn(app).execute(
        "SELECT project_id FROM project_keys WHERE project_key = ?", (project_key,),
    ).fetchone()["project_id"]


def _tree(client, *, key="key-1", project="alpha", tag="t"):
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_agent(key, project, f"s-{project}-{key}-{tag}"),
    ).get_json()["session_id"]
    run = client.post(
        f"/sessions/{session}/runs", json={"objective": "work"},
        headers=_agent(key, project, f"r-{project}-{key}-{tag}"),
    ).get_json()["run_id"]
    return session, run


def _insert_action(
    app, *, action_id, project_key="alpha", session_id, run_id,
    agent_id="agent-1", action_type="file_write", created_at="2099-01-01 00:00:00",
):
    _conn(app).execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json, created_at,
               project_id, session_id, run_id
           ) VALUES (?, '2020-01-01T00:00:00+00:00', ?, ?, 'filesystem',
                     '/tmp/x', '{}', ?, ?, ?, ?)""",
        (action_id, agent_id, action_type, created_at,
         _project_id(app, project_key), session_id, run_id),
    )
    _conn(app).commit()
    return action_id


def _insert_decision(
    app, *, decision_id, action_id, outcome="ALLOW", risk=0.1,
    project_key="alpha", session_id, run_id, created_at="2099-01-01 00:00:00",
):
    """Record a Decision. ``risk`` may be a float, ``None``, or raw JSON text."""
    if isinstance(risk, str):
        blob = risk
    elif risk is None:
        blob = json.dumps({"other": 1})
    else:
        blob = json.dumps({"overall_risk": risk})
    _conn(app).execute(
        """INSERT INTO decisions (
               decision_id, action_id, decision, triggered_rules_json,
               risk_scores_json, blast_radius_json, created_at,
               project_id, session_id, run_id
           ) VALUES (?, ?, ?, '[]', ?, '{}', ?, ?, ?, ?)""",
        (decision_id, action_id, outcome, blob, created_at,
         _project_id(app, project_key), session_id, run_id),
    )
    _conn(app).commit()
    return decision_id


def _ids(payload):
    return [item["action_id"] for item in payload["actions"]]


# --- scope ---------------------------------------------------------------------

def test_the_agent_listing_excludes_another_agents_actions(app):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    mine = _insert_action(app, action_id="mine", session_id=session, run_id=run)
    theirs = _insert_action(
        app, action_id="theirs", session_id=session, run_id=run, agent_id="agent-2",
    )

    payload = client.get("/actions?limit=100", headers=_agent("key-1")).get_json()

    assert mine in _ids(payload)
    assert theirs not in _ids(payload)


def test_the_agent_listing_excludes_another_projects_actions(app):
    client = app.test_client()
    session_a, run_a = _tree(client, project="alpha", tag="a")
    session_b, run_b = _tree(client, project="beta", tag="b")
    in_alpha = _insert_action(app, action_id="in-alpha", session_id=session_a, run_id=run_a)
    in_beta = _insert_action(
        app, action_id="in-beta", project_key="beta", session_id=session_b, run_id=run_b,
    )

    payload = client.get(
        "/actions?limit=100", headers=_agent(project="alpha"),
    ).get_json()

    assert in_alpha in _ids(payload)
    assert in_beta not in _ids(payload)


def test_the_operator_listing_spans_agents(app):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    mine = _insert_action(app, action_id="mine", session_id=session, run_id=run)
    theirs = _insert_action(
        app, action_id="theirs", session_id=session, run_id=run, agent_id="agent-2",
    )

    payload = client.get(
        f"/projects/{_project_id(app)}/actions?limit=100", headers=_admin(),
    ).get_json()

    assert {mine, theirs} <= set(_ids(payload))


def test_a_standalone_phase_one_action_never_appears(app):
    """No Project linkage, so the scope predicate excludes it by construction.

    It stays readable through its own compatible path; the listing simply is not
    that path.
    """
    client = app.test_client()
    _tree(client, tag="a")
    _conn(app).execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json
           ) VALUES ('standalone', '2020-01-01T00:00:00+00:00', 'agent-1',
                     'file_write', 'filesystem', '/tmp/x', '{}')""",
    )
    _conn(app).commit()

    payload = client.get("/actions?limit=100", headers=_agent()).get_json()

    assert "standalone" not in _ids(payload)
    # ...and it is still there, unmodified.
    assert _conn(app).execute(
        "SELECT project_id FROM actions WHERE action_id = 'standalone'",
    ).fetchone()["project_id"] is None


# --- Decision cardinality --------------------------------------------------------

def test_an_action_carries_all_of_its_decisions_in_order(app):
    """Re-evaluation appends; the read model must not pick one."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    for index, outcome in enumerate(("ALLOW", "ESCALATE", "DENY")):
        _insert_decision(
            app, decision_id=f"d{index}", action_id="act", outcome=outcome,
            session_id=session, run_id=run,
        )

    payload = client.get("/actions?limit=100", headers=_agent()).get_json()
    entry = next(item for item in payload["actions"] if item["action_id"] == "act")

    assert [d["outcome"] for d in entry["decisions"]] == ["ALLOW", "ESCALATE", "DENY"]


def test_decision_order_is_stable_across_repeated_reads(app):
    """Same second, so only the id tiebreak makes the order deterministic."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    for index in range(4):
        _insert_decision(
            app, decision_id=f"d{index}", action_id="act",
            session_id=session, run_id=run, created_at="2099-01-01 00:00:00",
        )

    first = client.get("/actions", headers=_agent()).get_json()["actions"][0]
    second = client.get("/actions", headers=_agent()).get_json()["actions"][0]

    assert [d["decision_id"] for d in first["decisions"]] == \
        [d["decision_id"] for d in second["decisions"]]


def test_a_filtered_read_still_returns_every_decision(app):
    """EXISTS selects the Action; it never trims the Action's Decisions.

    Otherwise a filtered and an unfiltered read of the same Action would show
    different bodies, and the caller could not tell which they were holding.
    """
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", outcome="ALLOW",
        session_id=session, run_id=run,
    )
    _insert_decision(
        app, decision_id="d1", action_id="act", outcome="ESCALATE",
        session_id=session, run_id=run,
    )

    filtered = client.get(
        "/actions?decision=ESCALATE", headers=_agent(),
    ).get_json()["actions"][0]
    unfiltered = client.get("/actions", headers=_agent()).get_json()["actions"][0]

    assert filtered == unfiltered
    assert {d["outcome"] for d in filtered["decisions"]} == {"ALLOW", "ESCALATE"}


def test_an_action_qualifies_when_any_decision_matches(app):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", outcome="ALLOW",
        session_id=session, run_id=run,
    )
    _insert_decision(
        app, decision_id="d1", action_id="act", outcome="DENY",
        session_id=session, run_id=run,
    )

    assert "act" in _ids(client.get("/actions?decision=DENY", headers=_agent()).get_json())
    assert "act" in _ids(client.get("/actions?decision=ALLOW", headers=_agent()).get_json())
    assert "act" not in _ids(
        client.get("/actions?decision=ESCALATE", headers=_agent()).get_json()
    )


def test_the_page_is_one_row_per_action_however_many_decisions(app):
    """An EXISTS subquery, not a join -- a join would duplicate the driving row."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    for index in range(5):
        _insert_decision(
            app, decision_id=f"d{index}", action_id="act", outcome="ALLOW",
            session_id=session, run_id=run,
        )

    payload = client.get("/actions?decision=ALLOW&limit=100", headers=_agent()).get_json()

    assert _ids(payload).count("act") == 1


# --- risk bands ------------------------------------------------------------------

@pytest.mark.parametrize("score,band", [
    (0.0, "low"), (0.5, "low"), (0.50001, "medium"),
    (0.79, "medium"), (0.79001, "high"), (1.0, "high"),
])
def test_risk_bands_match_the_canonical_bucketing(app, score, band):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", risk=score,
        session_id=session, run_id=run,
    )
    assert risk_level_for_score(score) == band

    matched = client.get(f"/actions?risk_level={band}", headers=_agent()).get_json()
    entry = client.get("/actions", headers=_agent()).get_json()["actions"][0]

    assert "act" in _ids(matched)
    assert entry["decisions"][0]["risk_level"] == band


def test_a_decision_with_no_risk_reports_null_and_matches_no_band(app):
    """Absent is legal, and is not the same as invalid."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", risk=None,
        session_id=session, run_id=run,
    )

    entry = client.get("/actions", headers=_agent()).get_json()["actions"][0]

    assert entry["decisions"][0]["risk_level"] is None
    assert entry["decisions"][0]["risk_score"] is None
    for band in ("low", "medium", "high"):
        assert "act" not in _ids(
            client.get(f"/actions?risk_level={band}", headers=_agent()).get_json()
        )


def test_a_sibling_decision_with_a_matching_band_still_qualifies_the_action(app):
    """C8: one Decision without risk must not hide an Action that has another."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", risk=None,
        session_id=session, run_id=run,
    )
    _insert_decision(
        app, decision_id="d1", action_id="act", risk=0.9,
        session_id=session, run_id=run,
    )

    assert "act" in _ids(
        client.get("/actions?risk_level=high", headers=_agent()).get_json()
    )


def test_a_boolean_risk_value_matches_no_band(app):
    """SQLite's json_extract returns 1 for JSON true; the guard must exclude it.

    Without the ``json_type`` check it would read as maximum risk.
    """
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", risk='{"overall_risk": true}',
        session_id=session, run_id=run,
    )

    assert "act" not in _ids(
        client.get("/actions?risk_level=high", headers=_agent()).get_json()
    )


def test_one_decision_must_satisfy_both_filters_not_one_each(app):
    """``decision`` and ``risk_level`` combine within a SINGLE Decision.

    The Action below has an ESCALATE Decision at low risk and an ALLOW Decision
    at high risk. Neither is both, so ``decision=ESCALATE&risk_level=high`` must
    not match. Two separate EXISTS subqueries would let the pair jointly satisfy
    the query -- reporting a high-risk escalation that never happened.
    """
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d-esc", action_id="act", outcome="ESCALATE", risk=0.1,
        session_id=session, run_id=run,
    )
    _insert_decision(
        app, decision_id="d-high", action_id="act", outcome="ALLOW", risk=0.9,
        session_id=session, run_id=run,
    )

    combined = client.get(
        "/actions?decision=ESCALATE&risk_level=high", headers=_agent(),
    ).get_json()

    assert "act" not in _ids(combined)
    # ...while each filter alone still matches, so the fixture is discriminating.
    assert "act" in _ids(
        client.get("/actions?decision=ESCALATE", headers=_agent()).get_json()
    )
    assert "act" in _ids(
        client.get("/actions?risk_level=high", headers=_agent()).get_json()
    )


def test_one_decision_satisfying_both_filters_does_match(app):
    """The positive case, so the test above is not passing for the wrong reason."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d-both", action_id="act", outcome="ESCALATE", risk=0.9,
        session_id=session, run_id=run,
    )

    payload = client.get(
        "/actions?decision=ESCALATE&risk_level=high", headers=_agent(),
    ).get_json()

    assert "act" in _ids(payload)


def test_decisions_recorded_in_the_same_second_order_by_id(app):
    """The id tiebreak, tested by making insertion order disagree with it.

    ``decisions.created_at`` comes from ``DEFAULT CURRENT_TIMESTAMP`` and stores
    whole seconds, so re-evaluations of one Action routinely tie. Without the
    tiebreak the order falls back to SQLite's storage order, which happens to be
    insertion order -- so the ids are inserted in reverse to make the two
    orderings visibly different.
    """
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    inserted = ["d-9", "d-7", "d-5", "d-3", "d-1"]
    for decision_id in inserted:
        _insert_decision(
            app, decision_id=decision_id, action_id="act",
            session_id=session, run_id=run, created_at="2099-01-01 00:00:00",
        )

    entry = client.get("/actions", headers=_agent()).get_json()["actions"][0]
    returned = [d["decision_id"] for d in entry["decisions"]]

    assert returned == sorted(inserted), "decisions are not ordered by their id"
    assert returned != inserted, "the fixture must make the two orders differ"


# --- malformed risk: the deliberate asymmetry -------------------------------------

def test_a_malformed_risk_blob_does_not_abort_the_whole_filtered_query(app):
    """One bad row must not take out every result.

    ``json_extract`` RAISES on malformed JSON, so a flat guard would abort the
    query. The nested CASE yields NULL instead, and the healthy Action is still
    returned.
    """
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="good", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="dg", action_id="good", risk=0.9,
        session_id=session, run_id=run,
    )
    _insert_action(app, action_id="bad", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="db", action_id="bad", risk="{not json",
        session_id=session, run_id=run,
    )

    payload = client.get("/actions?risk_level=high", headers=_agent()).get_json()

    assert "good" in _ids(payload)


def test_an_action_whose_only_decision_is_malformed_is_omitted_from_a_filtered_read(app):
    """Half of the documented asymmetry."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="bad", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="db", action_id="bad", risk="{not json",
        session_id=session, run_id=run,
    )

    for band in ("low", "medium", "high"):
        assert "bad" not in _ids(
            client.get(f"/actions?risk_level={band}", headers=_agent()).get_json()
        )


def test_an_unfiltered_read_fails_closed_on_a_malformed_risk(app):
    """The other half: rendering it would mean asserting a band it does not have.

    Fails loudly rather than quietly classifying a corrupt value.
    """
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="bad", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="db", action_id="bad", risk="{not json",
        session_id=session, run_id=run,
    )

    response = client.get("/actions", headers=_agent())

    assert response.status_code >= 400


def test_a_malformed_risk_is_never_reported_as_low(app):
    """The specific misclassification the fail-closed rule exists to prevent."""
    from voscus.domain.risk import parse_overall_risk  # noqa: PLC0415

    with pytest.raises(InvalidStoredRiskError):
        parse_overall_risk('{"overall_risk": "not a number"}')


# --- parentage ---------------------------------------------------------------------

def test_the_read_model_carries_the_parent_of_edge(app):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    parent = _insert_action(app, action_id="parent", session_id=session, run_id=run)
    child = _insert_action(app, action_id="child", session_id=session, run_id=run)
    record_parent_of(
        _conn(app), parent_id=parent, child_id=child,
        project_id=_project_id(app), created_by="agent-1",
    )

    payload = client.get("/actions?limit=100", headers=_agent()).get_json()
    by_id = {item["action_id"]: item for item in payload["actions"]}

    assert by_id["child"]["parent_action_id"] == parent
    assert by_id["parent"]["parent_action_id"] is None


def test_no_parent_action_id_column_was_added(app):
    """``action_relationships`` stays the sole authoritative representation."""
    columns = {
        row["name"] for row in
        _conn(app).execute("PRAGMA table_info(actions)").fetchall()
    }

    assert "parent_action_id" not in columns


# --- cost --------------------------------------------------------------------------

def test_the_listing_cost_does_not_grow_with_the_page(app):
    """Enrichment is two batched queries, not two per row."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    for index in range(10):
        _insert_action(app, action_id=f"act-{index}", session_id=session, run_id=run)
        _insert_decision(
            app, decision_id=f"d-{index}", action_id=f"act-{index}",
            session_id=session, run_id=run,
        )

    assert_query_count_is_independent_of_page_size(
        _conn(app),
        small=lambda: client.get("/actions?limit=1", headers=_agent()),
        large=lambda: client.get("/actions?limit=10", headers=_agent()),
        label="GET /actions",
    )


def test_the_cost_does_not_grow_with_decisions_or_relationships(app):
    """The richer fixture the plan calls for: Decisions and edges together."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    root = _insert_action(app, action_id="root", session_id=session, run_id=run)
    for index in range(8):
        child = _insert_action(app, action_id=f"c{index}", session_id=session, run_id=run)
        record_parent_of(
            _conn(app), parent_id=root, child_id=child,
            project_id=_project_id(app), created_by="agent-1",
        )
        for which in range(2):
            _insert_decision(
                app, decision_id=f"d{index}-{which}", action_id=child,
                session_id=session, run_id=run,
            )

    assert_query_count_is_independent_of_page_size(
        _conn(app),
        small=lambda: client.get("/actions?limit=1", headers=_agent()),
        large=lambda: client.get("/actions?limit=9", headers=_agent()),
        label="GET /actions with decisions and relationships",
    )


def test_the_listing_writes_nothing(app):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    before = _conn(app).execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]

    client.get("/actions", headers=_agent())

    assert _conn(app).execute(
        "SELECT COUNT(*) AS n FROM audit_log",
    ).fetchone()["n"] == before


def test_timestamps_use_the_canonical_utc_form(app):
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)

    entry = client.get("/actions", headers=_agent()).get_json()["actions"][0]

    assert entry["created_at"].endswith("+00:00")


def test_the_projection_emits_no_ambiguous_schema_version(app):
    """Two versioning axes meet here; a bare ``schema_version`` would not say which."""
    client = app.test_client()
    session, run = _tree(client, tag="a")
    _insert_action(app, action_id="act", session_id=session, run_id=run)
    _insert_decision(
        app, decision_id="d0", action_id="act", session_id=session, run_id=run,
    )

    entry = client.get("/actions", headers=_agent()).get_json()["actions"][0]

    assert "schema_version" not in entry
