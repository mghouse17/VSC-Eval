"""Typed list queries: what is accepted, what is refused, and what binds a cursor.

The filter matrix is a security surface, not a convenience. A filter that is
accepted and then ignored returns MORE rows than the caller asked for, which is
the wrong direction to fail when the filter was the narrowing one. So every
rejection below is asserted, not just the happy path.

Three subtleties get their own tests because they are where a plausible
implementation goes wrong:

**The fingerprint must ignore ``limit``.** Page size changes how much of an
ordered sequence is returned, never which records are in it. Binding it would
break a client that changes page size mid-traversal, for no safety gain.

**The fingerprint must be normalization-stable.** A filter supplied explicitly
and the same value arrived at by defaulting have to agree, or a first page and
its own continuation reject each other.

**Date bounds must be normalized to the column's precision.** The SQL side
resolves to milliseconds; a bound carrying microseconds would apply a precision
the comparison cannot express.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from voscus.db.listing import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    NORMALIZED_INSTANT,
    RISK_BANDS,
    RISK_BAND_EXPR,
    ActionQuery,
    DateRange,
    OrderSpec,
    ProjectQuery,
    QueryValidationError,
    RunQuery,
    SessionQuery,
    UnsupportedFilterError,
    assert_sortable,
    normalize_instant,
)
from voscus.domain_model.decision import risk_level_for_score

ALL_QUERIES = (ProjectQuery, SessionQuery, RunQuery, ActionQuery)


# --- unknown and refused filters ---------------------------------------------

@pytest.mark.parametrize("query_type", ALL_QUERIES)
def test_an_unknown_filter_is_refused_by_every_query(query_type):
    with pytest.raises(QueryValidationError, match="unknown filter"):
        query_type.from_params({"colour": "blue"})


@pytest.mark.parametrize("query_type", ALL_QUERIES)
@pytest.mark.parametrize("refused", ["activity_from", "activity_to"])
def test_an_activity_filter_is_refused_as_unsupported_not_unknown(query_type, refused):
    """Refused, never accepted-then-ignored.

    ``last_activity_at`` is derived from child rows, so there is no column to
    predicate on. The caller learns this is a capability gap, not a typo.
    """
    with pytest.raises(UnsupportedFilterError, match="not supported"):
        query_type.from_params({refused: "2026-01-01T00:00:00Z"})


@pytest.mark.parametrize("query_type", ALL_QUERIES)
@pytest.mark.parametrize("refused", ["order_by", "sort"])
def test_caller_chosen_ordering_is_refused(query_type, refused):
    """Ordering is fixed per query; a caller-chosen sort would unbind cursors."""
    with pytest.raises(UnsupportedFilterError):
        query_type.from_params({refused: "created_at"})


def test_a_filter_valid_on_one_entity_is_still_unknown_on_another():
    """The matrix is per-entity, and being per-entity is what makes it a matrix.

    Sessions are ordered and filtered on start/end; ``created_from`` belongs to
    Runs and Actions. Accepting it here would silently do nothing.
    """
    assert RunQuery.from_params({"created_from": "2026-01-01T00:00:00Z"})
    with pytest.raises(QueryValidationError, match="unknown filter"):
        SessionQuery.from_params({"created_from": "2026-01-01T00:00:00Z"})


# --- page size ---------------------------------------------------------------

@pytest.mark.parametrize("query_type", ALL_QUERIES)
def test_the_default_page_size_applies_when_no_limit_is_given(query_type):
    assert query_type.from_params({}).limit == DEFAULT_PAGE_SIZE


@pytest.mark.parametrize("bad", [0, -1, MAX_PAGE_SIZE + 1, "abc", 1.5, True, object()])
def test_an_out_of_range_or_malformed_limit_is_refused(bad):
    """``True`` is in the list on purpose: ``isinstance(True, int)`` is true in
    Python, so a naive integer check would accept ``limit=true`` as ``1``."""
    with pytest.raises(QueryValidationError, match="limit"):
        SessionQuery.from_params({"limit": bad})


def test_the_maximum_page_size_is_accepted_and_one_more_is_not():
    assert SessionQuery.from_params({"limit": MAX_PAGE_SIZE}).limit == MAX_PAGE_SIZE
    with pytest.raises(QueryValidationError):
        SessionQuery.from_params({"limit": MAX_PAGE_SIZE + 1})


def test_a_numeric_string_limit_is_accepted():
    """Query strings arrive as text; rejecting "25" would be a transport artifact."""
    assert SessionQuery.from_params({"limit": "25"}).limit == 25


# --- enums -------------------------------------------------------------------

def test_a_malformed_status_is_refused_with_the_allowed_values():
    with pytest.raises(QueryValidationError, match="must be one of"):
        SessionQuery.from_params({"status": "halfway"})


def test_run_and_session_status_vocabularies_are_not_interchangeable():
    """A Run is never ``active``; a Session is never ``running``."""
    assert SessionQuery.from_params({"status": "active"})
    with pytest.raises(QueryValidationError):
        SessionQuery.from_params({"status": "running"})
    assert RunQuery.from_params({"status": "running"})
    with pytest.raises(QueryValidationError):
        RunQuery.from_params({"status": "active"})


def test_decision_outcomes_are_the_canonical_domain_values():
    for outcome in ("ALLOW", "ESCALATE", "DENY"):
        assert ActionQuery.from_params({"decision": outcome}).decision == outcome
    with pytest.raises(QueryValidationError):
        ActionQuery.from_params({"decision": "escalate"})


def test_risk_levels_are_the_canonical_domain_values():
    for level in ("low", "medium", "high"):
        assert ActionQuery.from_params({"risk_level": level}).risk_level == level
    with pytest.raises(QueryValidationError):
        ActionQuery.from_params({"risk_level": "critical"})


# --- ranges ------------------------------------------------------------------

def test_a_range_whose_start_is_after_its_end_is_refused():
    with pytest.raises(QueryValidationError, match="must not be after"):
        RunQuery.from_params({
            "created_from": "2026-02-01T00:00:00Z",
            "created_to": "2026-01-01T00:00:00Z",
        })


def test_an_equal_start_and_end_is_accepted():
    """A single-instant window is a legitimate query, not an inverted one."""
    assert RunQuery.from_params({
        "created_from": "2026-01-01T00:00:00Z",
        "created_to": "2026-01-01T00:00:00Z",
    })


def test_a_malformed_timestamp_is_refused():
    with pytest.raises(QueryValidationError, match="ISO 8601"):
        RunQuery.from_params({"created_from": "last tuesday"})


def test_a_half_open_range_is_accepted_in_both_directions():
    assert RunQuery.from_params({"created_from": "2026-01-01T00:00:00Z"})
    assert RunQuery.from_params({"created_to": "2026-01-01T00:00:00Z"})


def test_range_bounds_are_normalized_to_the_columns_precision():
    """Both sides of the comparison must resolve the same way.

    A bound is converted to UTC and truncated to milliseconds, matching what
    ``NORMALIZED_INSTANT`` produces for the column.
    """
    bound = datetime(2026, 1, 1, 7, 0, 0, 123456, tzinfo=timezone(timedelta(hours=-5)))

    assert normalize_instant(bound) == "2026-01-01 12:00:00.123"


def test_a_range_clause_binds_normalized_values_not_raw_input():
    clauses, params = DateRange(
        datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC),
    ).clauses("NORM(x)")

    assert clauses == ["NORM(x) >= ?", "NORM(x) <= ?"]
    assert params == ["2026-01-01 00:00:00.000", "2026-01-02 00:00:00.000"]


def test_an_empty_range_contributes_no_clause():
    clauses, params = DateRange().clauses("NORM(x)")

    assert (clauses, params) == ([], [])


# --- fingerprints ------------------------------------------------------------

def test_the_fingerprint_ignores_page_size():
    """Changing page size mid-traversal must not invalidate a cursor."""
    small = SessionQuery.from_params({"status": "active", "limit": 10})
    large = SessionQuery.from_params({"status": "active", "limit": 200})

    assert small.filter_fingerprint() == large.filter_fingerprint()


def test_the_fingerprint_ignores_the_cursor_itself():
    plain = SessionQuery.from_params({"status": "active"})
    resumed = SessionQuery.from_params({"status": "active", "cursor": "v1.aaa.bbb"})

    assert plain.filter_fingerprint() == resumed.filter_fingerprint()


def test_the_fingerprint_is_stable_across_equivalent_spellings_of_a_bound():
    """Same instant, two offsets, one fingerprint.

    Otherwise a client that formats timestamps differently between pages would
    have its own continuation refused.
    """
    utc = RunQuery.from_params({"created_from": "2026-01-01T12:00:00+00:00"})
    offset = RunQuery.from_params({"created_from": "2026-01-01T07:00:00-05:00"})

    assert utc.filter_fingerprint() == offset.filter_fingerprint()


def test_the_fingerprint_changes_when_a_filter_changes():
    active = SessionQuery.from_params({"status": "active"})
    completed = SessionQuery.from_params({"status": "completed"})

    assert active.filter_fingerprint() != completed.filter_fingerprint()


def test_the_fingerprint_distinguishes_an_absent_filter_from_a_present_one():
    assert (
        SessionQuery.from_params({}).filter_fingerprint()
        != SessionQuery.from_params({"status": "active"}).filter_fingerprint()
    )


def test_the_fingerprint_distinguishes_which_filter_carried_a_value():
    """``agent_id=x`` and ``status=x`` must not collide."""
    assert (
        SessionQuery.from_params({"agent_id": "x"}).filter_fingerprint()
        != SessionQuery.from_params({"status": "active"}).filter_fingerprint()
    )


def test_each_query_kind_is_distinct():
    kinds = {query_type.KIND for query_type in ALL_QUERIES}

    assert len(kinds) == len(ALL_QUERIES)


# --- ordering ----------------------------------------------------------------

def test_the_order_clause_uses_the_shared_normalization_for_both_directions():
    descending = OrderSpec("s.started_at", "s.session_id")
    ascending = OrderSpec("p.created_at", "p.project_id", descending=False)

    assert descending.order_by() == (
        "ORDER BY strftime('%Y-%m-%d %H:%M:%f', s.started_at) DESC, s.session_id DESC"
    )
    assert ascending.order_by() == (
        "ORDER BY strftime('%Y-%m-%d %H:%M:%f', p.created_at) ASC, p.project_id ASC"
    )


def test_the_sort_expression_is_the_shared_constant():
    """One string, so an index built on it matches the query built on it."""
    assert OrderSpec("t.c", "t.id").normalized_sort == NORMALIZED_INSTANT.format(column="t.c")


@pytest.mark.parametrize("descending,operator", [(True, "<"), (False, ">")])
def test_the_keyset_clause_follows_the_order_direction(descending, operator):
    """An ASC page must advance forwards, a DESC page backwards.

    A fixed ``<`` would silently return the *first* page forever on an ASC query.
    """
    cursor = type("C", (), {"sort_value": "S", "tiebreak_id": "I"})()
    clause, params = OrderSpec("t.c", "t.id", descending=descending).keyset_clause(cursor)

    assert f"t.id {operator} ?" in clause
    assert params == ["S", "S", "I"]


def test_the_keyset_clause_admits_the_tie_case_explicitly():
    """Equal instants must still be traversable, via the id tiebreak."""
    cursor = type("C", (), {"sort_value": "S", "tiebreak_id": "I"})()
    clause, _params = OrderSpec("t.c", "t.id").keyset_clause(cursor)

    assert "= ?" in clause and "OR" in clause


# --- sortability backstop ----------------------------------------------------

def test_an_unreadable_sort_value_in_a_page_fails_closed():
    with pytest.raises(QueryValidationError, match="unreadable"):
        assert_sortable([{"sort_value": "2026-01-01 00:00:00.000"}, {"sort_value": None}],
                        column="sort_value")


def test_a_fully_readable_page_passes_the_backstop():
    assert_sortable([{"sort_value": "2026-01-01 00:00:00.000"}], column="sort_value")


# --- risk bands --------------------------------------------------------------

def test_the_bands_agree_with_the_canonical_bucketing_function():
    """The SQL bands and ``risk_level_for_score`` must not drift apart.

    Both derive from the engine's thresholds; this asserts they actually agree
    rather than merely importing the same names.
    """
    for score in (0.0, 0.25, 0.5, 0.500001, 0.6, 0.79, 0.790001, 0.9, 1.0):
        expected = risk_level_for_score(score)
        lower, upper = RISK_BANDS[expected]
        assert lower is None or score > lower, (score, expected)
        assert upper is None or score <= upper, (score, expected)


def test_the_bands_partition_the_whole_range_without_overlap():
    assert set(RISK_BANDS) == {"low", "medium", "high"}
    assert RISK_BANDS["low"][1] == RISK_BANDS["medium"][0]
    assert RISK_BANDS["medium"][1] == RISK_BANDS["high"][0]
    assert RISK_BANDS["low"][0] is None and RISK_BANDS["high"][1] is None


def test_no_decision_filter_produces_no_subquery():
    clause, params = ActionQuery.from_params({}).decision_exists_clause(
        risk_column="d2.risk_scores_json",
    )

    assert (clause, params) == ("", [])


def test_decision_and_risk_filters_share_one_exists_subquery():
    """One Decision must satisfy both, not one each.

    Two separate EXISTS clauses would let an ESCALATE Decision and an unrelated
    high-risk Decision jointly satisfy ``decision=ESCALATE&risk_level=high``.
    """
    clause, params = ActionQuery.from_params(
        {"decision": "ESCALATE", "risk_level": "high"},
    ).decision_exists_clause(risk_column="d2.risk_scores_json")

    assert clause.count("EXISTS") == 1
    assert params == ["ESCALATE", RISK_BANDS["high"][0]]


def test_the_risk_predicate_is_the_lazy_nested_case_not_a_flat_conjunction():
    """SQLite does not guarantee AND order; a flat guard could abort the query.

    ``json_extract`` raises on malformed JSON, so evaluating it before its
    ``json_valid`` guard would let one bad row take out every result.
    """
    expression = RISK_BAND_EXPR.format(column="x")

    assert expression.startswith("CASE WHEN json_valid(x) THEN CASE")
    assert "json_type(x, '$.overall_risk') IN ('real', 'integer')" in expression


def test_a_low_band_has_no_lower_bound_clause():
    clause, params = ActionQuery.from_params({"risk_level": "low"}).decision_exists_clause(
        risk_column="d2.risk_scores_json",
    )

    assert params == [RISK_BANDS["low"][1]]
    assert clause.count("<= ?") == 1 and "> ?" not in clause
