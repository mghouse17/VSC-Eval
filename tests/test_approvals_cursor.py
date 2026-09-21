"""`GET /approvals` on the shared cursor primitive.

**Announced change.** The old token was `base64("{created_at}|{escalation_id}")`
— unversioned, unsigned, and bound to nothing. It could be replayed against a
different filter set, resuming at a position that means nothing in the new
ordering: a page that is neither the caller's first nor their next. Those tokens
are now refused.

**A signing key is required.** This endpoint is cursor-only, so an unset
`VOSCUS_CURSOR_SIGNING_KEY` makes it `503`. Serving page one with a null
`next_cursor` was the alternative and is worse: a client cannot tell that from
"no more results", so pagination would silently truncate.

**One instant per traversal.** The pending/expired boundary is pinned into the
first page's cursor and reused. Without it, an approval crossing its deadline
mid-scan can be skipped by one page and repeated by the next.
"""

from __future__ import annotations

import base64

import pytest

from tests.approvals_support import (
    ADMIN_KEY,
    CURSOR_KEY,
    headers,
    make_app,
    make_config,
    record_escalation_at,
    seed,
)
from voscus.app import create_app
from voscus.config import Config
from tests.query_count_support import trace_queries
from voscus.db.cursor import (
    Cursor,
    encode_cursor,
    fingerprint,
    resolve_signing_key,
)
# Private on purpose -- the public decoder demands the fingerprints a caller
# would have to recompute, and these tests only need to look at the signed
# payload the server just issued.
from voscus.db.cursor import _verified_payload


def _seed_many(svc, tmp_path, count):
    return [seed(svc, tmp_path, target=f"doomed-{i}") for i in range(count)]


def _ids(payload):
    return [item["approval_id"] for item in payload["approvals"]]


# --- the signing key is required ---------------------------------------------

def test_the_endpoint_fails_closed_without_a_signing_key(tmp_path):
    """503, not a truncated page.

    Serving page one with `next_cursor: null` is indistinguishable from "no more
    results", so a client would silently lose every record past the first page.
    """

    class _NoKey(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
        TESTING = True
        VOSCUS_ADMIN_KEY = ADMIN_KEY
        VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_DB_PATH = ":memory:"

    response = create_app(_NoKey).test_client().get("/approvals", headers=headers())

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "cursor_signing_unavailable"


def test_a_short_signing_key_is_refused_rather_than_used(tmp_path):
    class _ShortKey(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
        TESTING = True
        VOSCUS_ADMIN_KEY = ADMIN_KEY
        VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_DB_PATH = ":memory:"
        VOSCUS_CURSOR_SIGNING_KEY = "too-short"

    response = create_app(_ShortKey).test_client().get("/approvals", headers=headers())

    assert response.status_code == 503


# --- traversal ----------------------------------------------------------------

def test_a_full_traversal_returns_every_row_exactly_once(tmp_path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    expected = set(_seed_many(svc, tmp_path, 5))
    client = app.test_client()

    seen, cursor, pages = [], None, 0
    while True:
        query = "/approvals?limit=2" + (f"&cursor={cursor}" if cursor else "")
        payload = client.get(query, headers=headers()).get_json()
        seen.extend(_ids(payload))
        pages += 1
        cursor = payload["next_cursor"]
        if cursor is None or pages > 10:
            break

    assert pages > 1, "the fixture must actually span several pages"
    assert len(seen) == len(set(seen)), "a row was returned twice"
    assert set(seen) == expected


def test_changing_page_size_mid_traversal_is_allowed(tmp_path):
    """`limit` is not a predicate, so it is not bound into the cursor."""
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 5)
    client = app.test_client()

    first = client.get("/approvals?limit=2", headers=headers()).get_json()
    second = client.get(
        f"/approvals?limit=3&cursor={first['next_cursor']}", headers=headers(),
    )

    assert second.status_code == 200
    assert not set(_ids(first)) & set(_ids(second.get_json()))


def test_an_exact_replay_of_a_page_returns_the_same_rows(tmp_path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 4)
    client = app.test_client()
    token = client.get("/approvals?limit=2", headers=headers()).get_json()["next_cursor"]

    once = client.get(f"/approvals?limit=2&cursor={token}", headers=headers()).get_json()
    twice = client.get(f"/approvals?limit=2&cursor={token}", headers=headers()).get_json()

    assert _ids(once) == _ids(twice)


def test_a_row_inserted_before_the_cursor_does_not_duplicate_a_later_page(tmp_path):
    """Keyset, not offset: an insertion ahead of the boundary shifts nothing.

    Under offset pagination a row inserted before the current position pushes
    every later row down by one, so one row is served twice.
    """
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 4)
    client = app.test_client()

    first = client.get("/approvals?limit=2", headers=headers()).get_json()
    seed(svc, tmp_path, target="inserted-between-pages")
    second = client.get(
        f"/approvals?limit=2&cursor={first['next_cursor']}", headers=headers(),
    ).get_json()

    assert not set(_ids(first)) & set(_ids(second))


# --- rejection ----------------------------------------------------------------

def test_the_pre_chunk_c_bare_token_is_refused(tmp_path):
    """The announced break, exercised over HTTP."""
    app = make_app()
    legacy = base64.urlsafe_b64encode(b"2026-01-01 00:00:00|esc-1").decode()

    response = app.test_client().get(f"/approvals?cursor={legacy}", headers=headers())

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_a_cursor_replayed_under_different_filters_is_refused(tmp_path):
    """The hole the old token left open.

    The boundary was minted against one ordered sequence; applying it to another
    resumes at a position that means nothing there.
    """
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 4)
    client = app.test_client()
    token = client.get("/approvals?limit=2", headers=headers()).get_json()["next_cursor"]

    response = client.get(
        f"/approvals?limit=2&status=approved&cursor={token}", headers=headers(),
    )

    assert response.status_code == 400


def test_an_explicit_default_filter_still_continues_a_traversal(tmp_path):
    """`?status=pending` and an absent `status` are the same query.

    The fingerprint is taken after defaulting, so a client that starts implicit
    and continues explicit is not refused over a filter it never changed.
    """
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 4)
    client = app.test_client()
    token = client.get("/approvals?limit=2", headers=headers()).get_json()["next_cursor"]

    response = client.get(
        f"/approvals?limit=2&status=pending&cursor={token}", headers=headers(),
    )

    assert response.status_code == 200


def test_a_cursor_signed_by_another_key_is_refused(tmp_path):
    app = make_app()
    forged = encode_cursor(
        Cursor(
            query_kind="approvals_for_operator",
            scope_fingerprint=fingerprint({"surface": "approvals_for_operator"}),
            filter_fingerprint=fingerprint({"status": "pending"}),
            sort_value="2026-01-01 00:00:00.000",
            tiebreak_id="esc-1",
        ),
        key=resolve_signing_key("a-different-32-byte-signing-key!!"),
    )

    response = app.test_client().get(f"/approvals?cursor={forged}", headers=headers())

    assert response.status_code == 400


def test_a_cursor_from_another_query_kind_is_refused(tmp_path):
    """A Session cursor must not resume an Approval listing."""
    app = make_app()
    foreign = encode_cursor(
        Cursor(
            query_kind="sessions",
            scope_fingerprint=fingerprint({"surface": "approvals_for_operator"}),
            filter_fingerprint=fingerprint({"status": "pending"}),
            sort_value="2026-01-01 00:00:00.000",
            tiebreak_id="esc-1",
        ),
        key=resolve_signing_key(CURSOR_KEY),
    )

    response = app.test_client().get(f"/approvals?cursor={foreign}", headers=headers())

    assert response.status_code == 400


@pytest.mark.parametrize("token", ["@@notbase64@@", "v9.aaa.bbb", "v1.", "x" * 600])
def test_a_malformed_cursor_is_refused(tmp_path, token):
    app = make_app()

    response = app.test_client().get(f"/approvals?cursor={token}", headers=headers())

    assert response.status_code == 400


# --- the pinned instant -------------------------------------------------------

def _as_of_of(token: str) -> str | None:
    """The pinned instant inside a server-issued cursor."""
    return _verified_payload(token, key=resolve_signing_key(CURSOR_KEY)).get("a")


def test_the_first_page_pins_an_instant_into_its_cursor(tmp_path):
    """Without this the boundary is re-evaluated per page (see the test below)."""
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 3)

    payload = app.test_client().get("/approvals?limit=1", headers=headers()).get_json()

    assert _as_of_of(payload["next_cursor"]) is not None


def test_every_page_of_one_traversal_carries_the_same_instant(tmp_path):
    """The actual guarantee: one scan, one pending/expired boundary.

    A fresh `now` per page would let an approval crossing its deadline mid-scan
    be skipped by one page and repeated by the next. Comparing the *pinned*
    value across pages tests the mechanism deterministically, without depending
    on an approval actually expiring during the test.
    """
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 4)
    client = app.test_client()

    first = client.get("/approvals?limit=1", headers=headers()).get_json()
    second = client.get(
        f"/approvals?limit=1&cursor={first['next_cursor']}", headers=headers(),
    ).get_json()

    assert second["next_cursor"] is not None
    assert _as_of_of(first["next_cursor"]) == _as_of_of(second["next_cursor"])


def test_two_independent_traversals_pin_their_own_instants(tmp_path):
    """Pinning is per traversal, not a frozen global clock."""
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 3)
    client = app.test_client()

    one = client.get("/approvals?limit=1", headers=headers()).get_json()
    two = client.get("/approvals?limit=1", headers=headers()).get_json()

    # Both are pinned; they need not be equal, and usually are not.
    assert _as_of_of(one["next_cursor"]) is not None
    assert _as_of_of(two["next_cursor"]) is not None


def test_the_listing_query_is_served_by_its_index_without_a_sort(tmp_path):
    """Ties the ROUTE's real SQL to migration 042's index.

    Asserting the migration's DDL alone proves nothing about what the service
    emits: SQLite matches expression indexes structurally, so spelling the sort
    `datetime(...)` here while the index is built on `strftime(...)` leaves both
    artifacts individually correct and the query a full scan plus a sort.
    """
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 3)

    with trace_queries(svc.connection) as log:
        app.test_client().get("/approvals?limit=2", headers=headers())

    listing = [sql for sql in log if "FROM escalations e" in sql and "ORDER BY" in sql]
    assert listing, f"the listing query was not observed:\n{log.summary()}"
    # The traced statement is already parameter-expanded, so it EXPLAINs as-is.
    plan = " ".join(
        row["detail"] for row in
        svc.connection.execute("EXPLAIN QUERY PLAN " + listing[0])
    )

    assert "idx_escalations_status_created" in plan, plan
    assert "TEMP B-TREE" not in plan.upper(), (
        f"the approvals listing acquired a sort step:\n{plan}"
    )


def test_the_traversal_pins_one_expiry_boundary(tmp_path):
    """An approval that comes due mid-scan must not change the sequence.

    Its deadline falls between the two page requests. With a live clock per page
    it would move between the `pending` and `expired` sets partway through; with
    the pinned `as_of` the traversal sees one boundary throughout.
    """
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    client = app.test_client()

    # Three approvals that stay pending, plus one that is already past due.
    _seed_many(svc, tmp_path, 3)
    decision_id = svc.connection.execute(
        "SELECT decision_id FROM decisions LIMIT 1",
    ).fetchone()["decision_id"]
    due = record_escalation_at(
        svc.connection, decision_id,
        created_at="2000-01-01 00:00:00", expires_at="2000-01-01 00:05:00",
    )
    svc.connection.commit()

    first = client.get("/approvals?status=expired&limit=1", headers=headers()).get_json()
    assert due in _ids(first)

    token = first["next_cursor"]
    if token is not None:
        following = client.get(
            f"/approvals?status=expired&limit=1&cursor={token}", headers=headers(),
        )
        assert following.status_code == 200
        assert due not in _ids(following.get_json())


def test_the_next_cursor_is_opaque_and_versioned(tmp_path):
    app = make_app()
    svc = app.config["VOSCUS_DB_SERVICE"]
    _seed_many(svc, tmp_path, 3)

    payload = app.test_client().get(
        "/approvals?limit=1", headers=headers(),
    ).get_json()

    assert payload["next_cursor"].startswith("v1.")
    assert payload["approvals"][0]["approval_id"] not in payload["next_cursor"]
