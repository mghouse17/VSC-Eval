"""Identifiers interpolated into request paths stay ONE path segment.

Guarantee under test (documented in src/voscus_sdk/README.md, "Request safety"):
every id the SDK places in a URL path goes through ``path_segment`` — values
that can never be an id are refused with ``VoscusValidationError`` before any
network I/O, and everything else is percent-encoded so it cannot add path
segments, a query or a fragment (e.g. ``"../admin/reload-policy"`` cannot
retarget an authenticated request).
"""

from __future__ import annotations

from typing import Any, Callable

import httpx
import pytest

from tests.sdk.support import approval_body, make_client
from voscus_sdk import VoscusOperatorClient
from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import path_segment

_BAD_IDS = ["", "  ", ".", "..", "a\nb", "a\x00b", None, 42]


@pytest.mark.parametrize("value", _BAD_IDS)
def test_path_segment_refuses_impossible_ids(value):
    with pytest.raises(VoscusValidationError, match="approval_id"):
        path_segment(value, field="approval_id")


@pytest.mark.parametrize(("value", "encoded"), [
    ("7e4ae2e8-6aeb-445f-9164-3b713630ab5a", "7e4ae2e8-6aeb-445f-9164-3b713630ab5a"),
    ("sess_01HZX", "sess_01HZX"),
    ("gh_deadbeef", "gh_deadbeef"),
    ("../admin/reload-policy", "..%2Fadmin%2Freload-policy"),
    ("a?b#c", "a%3Fb%23c"),
    ("a%2Fb", "a%252Fb"),
])
def test_path_segment_encodes_reserved_characters(value, encoded):
    assert path_segment(value, field="id") == encoded


def _refusing_handler(sent: list[str]) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(500)
    return handler


def _agent_calls() -> list[tuple[str, Callable[[Any, str], Any]]]:
    return [
        ("approvals.get", lambda c, i: c.approvals.get(i)),
        ("executions.get", lambda c, i: c.executions.get(i)),
        ("executions.claim", lambda c, i: c.executions.claim(i, lease_owner="w1")),
        ("sessions.get", lambda c, i: c.sessions.get(i)),
        ("runs.get", lambda c, i: c.runs.get(i)),
    ]


def _operator_calls() -> list[tuple[str, Callable[[Any, str], Any]]]:
    return [
        ("approvals.approve", lambda c, i: c.approvals.approve(i, reason="r")),
        ("approvals.reject", lambda c, i: c.approvals.reject(i, reason="r")),
        ("projects.get", lambda c, i: c.projects.get(i)),
        ("projects.archive", lambda c, i: c.projects.archive(i)),
        ("recovery.get", lambda c, i: c.recovery.get(i)),
        ("recovery.reconcile", lambda c, i: c.recovery.reconcile(i)),
    ]


def _operator_client(handler):
    return VoscusOperatorClient(
        operator_key="operator-secret", agent_api_key="agent-secret",
        base_url="https://voscus.test", default_project_key="project-1",
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.parametrize("bad_id", ["..", "", "a\nb"])
@pytest.mark.parametrize(("name", "call"), _agent_calls(), ids=lambda v: v
                         if isinstance(v, str) else "")
def test_agent_client_refuses_impossible_ids_before_io(name, call, bad_id):
    del name
    sent: list[str] = []
    with make_client(_refusing_handler(sent)) as client:
        with pytest.raises(VoscusValidationError):
            call(client, bad_id)
    assert not sent


@pytest.mark.parametrize("bad_id", ["..", "", "a\nb"])
@pytest.mark.parametrize(("name", "call"), _operator_calls(), ids=lambda v: v
                         if isinstance(v, str) else "")
def test_operator_client_refuses_impossible_ids_before_io(name, call, bad_id):
    del name
    sent: list[str] = []
    with _operator_client(_refusing_handler(sent)) as client:
        with pytest.raises(VoscusValidationError):
            call(client, bad_id)
    assert not sent


def test_traversal_id_cannot_retarget_operator_request():
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.raw_path.decode("ascii"))
        return httpx.Response(200, json=approval_body(status="approved"))

    with _operator_client(handler) as client:
        client.approvals.approve("../../admin/reload-policy", reason="r")

    assert paths == ["/approvals/..%2F..%2Fadmin%2Freload-policy/approve"]


def test_traversal_id_cannot_retarget_agent_request():
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.raw_path.decode("ascii"))
        return httpx.Response(200, json=approval_body())

    with make_client(handler) as client:
        client.approvals.get("../executions/x")

    assert paths == ["/approvals/..%2Fexecutions%2Fx"]
