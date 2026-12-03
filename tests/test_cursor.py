"""Cursor tokens: opaque, signed, query-bound, and carrying no authority.

Four properties, each with a way of failing that a round-trip test alone would
not notice:

**Signed.** A cursor may carry a pinned ``as_of`` that decides whether an
Approval reads as pending or expired. If the payload were merely encoded, a
caller could edit that instant and change domain output. So every mutation of
the payload must be refused, not just a syntactically broken one.

**Bound to its query.** A token issued for one kind/scope/filter set must not
answer for another. Otherwise a caller switching filters mid-traversal resumes
from a position that means nothing in the new ordering -- a page that is neither
their first nor their next.

**Not authorization.** Nothing in the payload identifies a principal. The tests
assert that structurally, because "we did not add one" is a property that decays
the moment someone finds it convenient.

**Cheap to reject.** Size is checked before any base64 or JSON work, so a hostile
token cannot buy decode effort.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json

import pytest

from voscus.db.cursor import (
    CURSOR_VERSION,
    MAX_CURSOR_TOKEN_BYTES,
    MIN_SIGNING_KEY_BYTES,
    Cursor,
    CursorSigningUnavailableError,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
    fingerprint,
    resolve_signing_key,
)

KEY = b"k" * MIN_SIGNING_KEY_BYTES
OTHER_KEY = b"j" * MIN_SIGNING_KEY_BYTES

KIND = "sessions_for_agent"
SCOPE = fingerprint({"project_id": "p-1", "agent_id": "agent-1"})
FILTERS = fingerprint({"status": "active"})


def _cursor(**overrides) -> Cursor:
    fields = {
        "query_kind": KIND,
        "scope_fingerprint": SCOPE,
        "filter_fingerprint": FILTERS,
        "sort_value": "2099-03-01 08:00:00.000",
        "tiebreak_id": "01a05057-cada-7d22-a524-cda5408fd316",
    }
    fields.update(overrides)
    return Cursor(**fields)


def _decode(token, *, key=KEY, kind=KIND, scope=SCOPE, filters=FILTERS) -> Cursor:
    return decode_cursor(
        token, key=key, query_kind=kind,
        scope_fingerprint=scope, filter_fingerprint=filters,
    )


def _payload_of(token: str) -> dict:
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _encode_part(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _resign(payload: dict, *, key: bytes) -> str:
    """Re-emit a (possibly edited) payload signed with ``key``.

    Passing ``OTHER_KEY`` models a caller editing a token they hold; passing
    ``KEY`` models the server itself, which is a different claim entirely.
    """
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(key, raw, hashlib.sha256).digest()
    return f"v{CURSOR_VERSION}.{_encode_part(raw)}.{_encode_part(signature)}"


# --- round trip --------------------------------------------------------------

def test_a_cursor_round_trips_through_its_token():
    cursor = _cursor()

    assert _decode(encode_cursor(cursor, key=KEY)) == cursor


def test_a_pinned_as_of_survives_the_round_trip():
    cursor = _cursor(as_of="2099-03-01 12:00:00.000")

    assert _decode(encode_cursor(cursor, key=KEY)).as_of == "2099-03-01 12:00:00.000"


def test_an_absent_as_of_stays_absent():
    assert _decode(encode_cursor(_cursor(), key=KEY)).as_of is None


def test_the_token_is_opaque_and_versioned():
    token = encode_cursor(_cursor(), key=KEY)

    assert token.startswith(f"v{CURSOR_VERSION}.")
    # The position must not be legible without decoding; a client that reads it
    # will eventually depend on it.
    assert "2099-03-01" not in token


def test_encoding_is_deterministic():
    """Same cursor, same key, same token -- so an exact replay is byte-identical."""
    assert encode_cursor(_cursor(), key=KEY) == encode_cursor(_cursor(), key=KEY)


# --- signing -----------------------------------------------------------------

def test_a_token_signed_by_another_key_is_refused():
    with pytest.raises(InvalidCursorError):
        _decode(encode_cursor(_cursor(), key=OTHER_KEY))


def test_an_edited_as_of_is_refused():
    """The reason cursors are signed at all.

    ``as_of`` decides whether an Approval reads as pending or expired, so an
    editable one changes domain output rather than a scroll position.
    """
    token = encode_cursor(_cursor(as_of="2099-03-01 12:00:00.000"), key=KEY)
    payload = _payload_of(token)
    payload["a"] = "2099-01-01 00:00:00.000"

    with pytest.raises(InvalidCursorError):
        _decode(_resign(payload, key=OTHER_KEY))


def test_an_edited_position_is_refused():
    token = encode_cursor(_cursor(), key=KEY)
    payload = _payload_of(token)
    payload["t"] = "2099-12-31 23:59:59.999"

    with pytest.raises(InvalidCursorError):
        _decode(_resign(payload, key=OTHER_KEY))


def test_an_edited_payload_resigned_with_the_real_key_is_accepted_by_design():
    """Signing proves origin, not that the server chose this exact position.

    Anyone holding the server key IS the server. This test exists so the
    guarantee is not overstated: the signature stops a *caller* editing a
    payload, and the ownership predicate -- not the cursor -- is what stops them
    seeing another principal's rows.
    """
    payload = _payload_of(encode_cursor(_cursor(), key=KEY))
    payload["t"] = "2099-12-31 23:59:59.999"

    assert _decode(_resign(payload, key=KEY)).sort_value == "2099-12-31 23:59:59.999"


def test_a_truncated_signature_is_refused():
    token = encode_cursor(_cursor(), key=KEY)

    with pytest.raises(InvalidCursorError):
        _decode(token[:-4])


# --- query binding -----------------------------------------------------------

def test_a_cursor_from_a_different_query_kind_is_refused():
    token = encode_cursor(_cursor(), key=KEY)

    with pytest.raises(InvalidCursorError, match="does not match this query"):
        _decode(token, kind="runs_for_agent")


def test_a_cursor_from_a_different_scope_is_refused():
    """Agent B may not resume agent A's traversal, even before the SQL runs."""
    token = encode_cursor(_cursor(), key=KEY)
    other_scope = fingerprint({"project_id": "p-1", "agent_id": "agent-2"})

    with pytest.raises(InvalidCursorError, match="does not match this query"):
        _decode(token, scope=other_scope)


def test_a_cursor_from_a_different_filter_set_is_refused():
    token = encode_cursor(_cursor(), key=KEY)

    with pytest.raises(InvalidCursorError, match="does not match this query"):
        _decode(token, filters=fingerprint({"status": "completed"}))


def test_filter_fingerprints_ignore_key_order():
    """Key order is not part of a query's identity."""
    assert fingerprint({"a": 1, "b": 2}) == fingerprint({"b": 2, "a": 1})


def test_filter_fingerprints_distinguish_different_values():
    assert fingerprint({"status": "active"}) != fingerprint({"status": "completed"})


# --- malformed / version -----------------------------------------------------

@pytest.mark.parametrize("token", [
    "",
    "not-a-cursor",
    "v1.",
    "v1.onlyonepart",
    "v1..",
    "v1.@@@@.@@@@",
])
def test_a_malformed_token_is_refused(token):
    with pytest.raises(InvalidCursorError):
        _decode(token)


def test_a_non_string_token_is_refused():
    with pytest.raises(InvalidCursorError):
        _decode(12345)


def test_an_unknown_version_prefix_is_refused():
    token = encode_cursor(_cursor(), key=KEY)

    with pytest.raises(InvalidCursorError, match="version is not supported"):
        _decode("v99." + token.split(".", 1)[1])


def test_the_pre_chunk_c_bare_token_is_refused():
    """The announced break: the old `GET /approvals` cursor no longer decodes.

    It was base64 of ``"{created_at}|{escalation_id}"`` with no version, no
    signature and no query binding.
    """
    legacy = base64.urlsafe_b64encode(b"2026-01-01 00:00:00|esc-1").decode()

    with pytest.raises(InvalidCursorError):
        _decode(legacy)


def test_an_oversized_token_is_refused_before_it_is_decoded():
    """Size is the first gate, so a hostile token cannot buy decode work."""
    with pytest.raises(InvalidCursorError, match="size limit"):
        _decode("v1." + "A" * (MAX_CURSOR_TOKEN_BYTES + 10))


def test_a_real_token_stays_well_inside_the_size_cap():
    token = encode_cursor(_cursor(as_of="2099-03-01 12:00:00.000"), key=KEY)

    assert len(token.encode()) <= MAX_CURSOR_TOKEN_BYTES


# --- signing key resolution --------------------------------------------------

def test_an_absent_signing_key_fails_closed():
    with pytest.raises(CursorSigningUnavailableError):
        resolve_signing_key(None)


def test_a_blank_signing_key_fails_closed():
    with pytest.raises(CursorSigningUnavailableError):
        resolve_signing_key("   ")


def test_a_short_signing_key_is_refused():
    with pytest.raises(CursorSigningUnavailableError, match="at least"):
        resolve_signing_key("x" * (MIN_SIGNING_KEY_BYTES - 1))


def test_a_sufficient_signing_key_resolves():
    assert resolve_signing_key("x" * MIN_SIGNING_KEY_BYTES) == b"x" * MIN_SIGNING_KEY_BYTES


def test_signing_unavailability_is_not_a_client_error():
    """It maps to 503, so it must not be catchable as an invalid-cursor 400."""
    assert not issubclass(CursorSigningUnavailableError, InvalidCursorError)


# --- carries no authority ----------------------------------------------------

def test_the_cursor_dataclass_has_no_principal_field():
    """Structural, not conventional: the absence must be enforced.

    A cursor that carried an agent id would be an authorization token, and the
    next reader would reasonably assume it had been checked.
    """
    forbidden = {
        "agent_id", "owner_agent_id", "principal", "principal_id", "actor",
        "actor_id", "api_key", "credential", "token", "operator", "operator_id",
        "project_id", "project_key", "project_scope",
    }
    names = {field.name for field in dataclasses.fields(Cursor)}

    assert names & forbidden == set()


def test_the_encoded_payload_contains_no_raw_scope_value():
    """Only a fingerprint of the scope travels, never the scope itself."""
    token = encode_cursor(_cursor(), key=KEY)
    payload = _payload_of(token)

    assert "p-1" not in json.dumps(payload)
    assert "agent-1" not in json.dumps(payload)


def test_a_cursor_is_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        _cursor().sort_value = "tampered"
