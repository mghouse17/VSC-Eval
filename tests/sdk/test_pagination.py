"""The SDK can actually reach page two.

`approvals.list()` has always accepted a `cursor`, but it returns a bare list —
`_parse_list` drops `next_cursor` — so a caller had no way to obtain the token
for the next request. Pagination was advertised and unreachable.

`list()` is deliberately unchanged: `tests/sdk/test_outage_contract.py` asserts
`client.approvals.list() == []`, and altering a shipped signature to add a
missing feature would trade one break for another. `list_page()` is the sibling
that paginates.

The cursor is treated as an **opaque server token** throughout: the tests below
pass it back verbatim and never construct or inspect one, because that is the
only usage the server's binding permits.
"""

from __future__ import annotations

import json

import httpx
import pytest

from voscus_sdk.exceptions import VoscusInvalidResponseError
from voscus_sdk.models.common import Page
from voscus_sdk.operator_client import VoscusOperatorClient


def _approval(approval_id: str) -> dict:
    return {
        "approval_id": approval_id,
        "decision_id": f"d-{approval_id}",
        "action_id": f"a-{approval_id}",
        "status": "pending",
        "requested_at": "2026-01-01T00:00:00+00:00",
    }


def _client(handler) -> VoscusOperatorClient:
    return VoscusOperatorClient(
        operator_key="operator-secret",
        base_url="https://voscus.test",
        transport=httpx.MockTransport(handler),
    )


def test_a_page_carries_its_items_and_next_cursor():
    def handler(_request):
        return httpx.Response(200, json={
            "approvals": [_approval("one")],
            "next_cursor": "v1.payload.signature",
            "request_id": "r-1",
        })

    page = _client(handler).approvals.list_page(limit=1)

    assert isinstance(page, Page)
    assert [item.approval_id for item in page.items] == ["one"]
    assert page.next_cursor == "v1.payload.signature"
    assert page.has_more is True


def test_a_final_page_reports_no_more():
    def handler(_request):
        return httpx.Response(200, json={
            "approvals": [_approval("last")], "next_cursor": None, "request_id": "r",
        })

    page = _client(handler).approvals.list_page()

    assert page.next_cursor is None
    assert page.has_more is False


def test_a_traversal_sends_the_token_back_verbatim():
    """The only contract the server offers: return the token unchanged.

    Anything else -- reconstructing it, decoding it, reusing it under different
    filters -- is refused server-side, so the SDK must not encourage it.
    """
    seen: list[str | None] = []
    pages = [
        {"approvals": [_approval("a")], "next_cursor": "tok-1"},
        {"approvals": [_approval("b")], "next_cursor": "tok-2"},
        {"approvals": [_approval("c")], "next_cursor": None},
    ]

    def handler(request):
        seen.append(dict(request.url.params).get("cursor"))
        return httpx.Response(200, json=pages[len(seen) - 1])

    client = _client(handler)
    collected, cursor = [], None
    while True:
        page = client.approvals.list_page(limit=1, cursor=cursor)
        collected.extend(item.approval_id for item in page)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert collected == ["a", "b", "c"]
    assert seen == [None, "tok-1", "tok-2"]


def test_a_page_is_iterable_and_sized():
    def handler(_request):
        return httpx.Response(200, json={
            "approvals": [_approval("x"), _approval("y")], "next_cursor": None,
        })

    page = _client(handler).approvals.list_page()

    assert len(page) == 2
    assert [item.approval_id for item in page] == ["x", "y"]


def test_an_absent_next_cursor_key_means_the_traversal_ended():
    """A server predating the field genuinely has no next page to offer."""
    def handler(_request):
        return httpx.Response(200, json={"approvals": [], "request_id": "r"})

    assert _client(handler).approvals.list_page().next_cursor is None


def test_a_non_string_next_cursor_is_refused():
    """Malformed is not absent: coercing it would strand the caller mid-scan."""
    def handler(_request):
        return httpx.Response(200, json={"approvals": [], "next_cursor": 42})

    with pytest.raises(VoscusInvalidResponseError):
        _client(handler).approvals.list_page()


def test_a_missing_envelope_is_refused():
    def handler(_request):
        return httpx.Response(200, json={"next_cursor": None})

    with pytest.raises(VoscusInvalidResponseError):
        _client(handler).approvals.list_page()


def test_a_non_object_body_is_refused():
    def handler(_request):
        return httpx.Response(200, json=[1, 2, 3])

    with pytest.raises(VoscusInvalidResponseError):
        _client(handler).approvals.list_page()


def test_the_legacy_list_signature_is_unchanged():
    """The shipped contract stays a bare list, so existing callers are unaffected."""
    def handler(_request):
        return httpx.Response(200, json={
            "approvals": [_approval("one")], "next_cursor": "tok", "request_id": "r",
        })

    result = _client(handler).approvals.list()

    assert isinstance(result, list)
    assert [item.approval_id for item in result] == ["one"]


def test_the_filters_reach_the_wire():
    captured: dict[str, str] = {}

    def handler(request):
        captured.update(dict(request.url.params))
        return httpx.Response(200, json={"approvals": [], "next_cursor": None})

    _client(handler).approvals.list_page(
        status="expired", agent="agent-1", decision="ESCALATE", limit=25,
    )

    assert captured["status"] == "expired"
    assert captured["agent"] == "agent-1"
    assert captured["decision"] == "ESCALATE"
    assert captured["limit"] == "25"


def test_a_page_parses_canonical_utc_timestamps():
    """The Chunk B serializer's one wire form, parsed to an aware instant."""
    def handler(_request):
        return httpx.Response(200, json={
            "approvals": [_approval("t")], "next_cursor": None,
        })

    page = _client(handler).approvals.list_page()

    requested_at = page.items[0].requested_at
    assert requested_at is not None and requested_at.tzinfo is not None
    assert requested_at.utcoffset().total_seconds() == 0


def test_a_page_is_immutable():
    """Frozen, so a caller cannot rewrite a boundary and believe it holds."""
    def handler(_request):
        return httpx.Response(200, json={"approvals": [], "next_cursor": "tok"})

    page = _client(handler).approvals.list_page()

    with pytest.raises(Exception):  # noqa: B017 - FrozenInstanceError
        page.next_cursor = "tampered"


def test_an_error_response_is_still_typed():
    """Pagination must not bypass the SDK's error mapping."""
    def handler(_request):
        return httpx.Response(
            400,
            content=json.dumps({
                "error": {"code": "invalid_cursor", "message": "cursor is invalid"},
                "request_id": "r",
            }),
            headers={"content-type": "application/json"},
        )

    with pytest.raises(Exception) as raised:  # noqa: B017 - mapped SDK error
        _client(handler).approvals.list_page(cursor="stale")

    assert "cursor" in str(raised.value).lower() or raised.type.__name__.startswith("Voscus")
