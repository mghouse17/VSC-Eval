"""SDK: the Session listing page, and ``cancel()``.

Two shapes the client had no way to express before: a typed page of Sessions
with their child summary, and a cancellation as its own call rather than a
status typed into ``complete()``.

The assertions are split deliberately. Request-shape tests assert on what
reaches the wire, because a client defect is usually a field that never left;
parsing tests assert on what comes back, because the counts are optional and a
model that coerced an absent count to 0 would report a number the server never
sent.
"""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import make_client
from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import Page, ResponseMeta
from voscus_sdk.models.sessions import ActiveRun, Session, SessionListItem, SessionStatus

SESSION_ID = "01a0369e-a164-7b22-9e06-962b736ef834"


def _session_body(**overrides):
    body = {
        "session_id": SESSION_ID,
        "agent_name": "codex",
        "status": "active",
        "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": None,
        "last_activity_at": "2026-01-01T00:05:00+00:00",
        "failure_code": None,
        "failure_summary": None,
        "summary": None,
        "metadata": {},
        "request_id": "req-1",
    }
    body.update(overrides)
    return body


def _list_item(**overrides):
    item = {
        "session_id": SESSION_ID,
        "status": "active",
        "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": None,
        "last_activity_at": "2026-01-01T00:05:00+00:00",
        "failure_code": None,
        "failure_summary": None,
        "summary": None,
        "run_count": 3,
        "active_run_count": 1,
        "action_count": 12,
        "decision_count": 12,
        "execution_count": 8,
        "final_outcome": None,
        "active_run": {
            "run_id": "run-1",
            "status": "running",
            "objective": "ship it",
            "started_at": "2026-01-01T00:01:00+00:00",
            "last_activity_at": "2026-01-01T00:05:00+00:00",
        },
    }
    item.update(overrides)
    return item


def _recorder(response_body):
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=response_body)

    return calls, handler


def _meta(body=None) -> ResponseMeta:
    return ResponseMeta(
        request_id="req-1", idempotency_key=None, status_code=200, raw=body or {},
    )


def _session_model():
    return Session.from_response(_session_body(), meta=_meta())


def _parse_item(**overrides) -> SessionListItem:
    return SessionListItem.from_response(_list_item(**overrides), meta=_meta())


# --- cancel: what reaches the wire -------------------------------------------


def test_cancel_posts_the_reason_to_the_cancel_route():
    calls, handler = _recorder(_session_body(status="cancelled", summary="superseded"))
    with make_client(handler) as client:
        session = client.sessions.cancel(
            _session_model(), summary="superseded", project_key="project-1",
        )

    assert calls[0].method == "POST"
    assert calls[0].url.path == f"/sessions/{SESSION_ID}/cancel"
    assert json.loads(calls[0].content) == {"summary": "superseded"}
    assert session.status is SessionStatus.CANCELLED


def test_cancel_carries_an_idempotency_key_and_the_project_key():
    calls, handler = _recorder(_session_body(status="cancelled"))
    with make_client(handler) as client:
        client.sessions.cancel(
            _session_model(), summary="stop", project_key="project-1",
        )

    assert calls[0].headers["Idempotency-Key"]
    assert calls[0].headers["X-Voscus-Project-Key"] == "project-1"


def test_cancel_sends_the_callers_exact_bytes():
    """Stripping client-side would make an idempotent retry a 409.

    The server fingerprints what it stores, so a summary normalized here and
    not there is a different request under the same key.
    """
    calls, handler = _recorder(_session_body(status="cancelled"))
    with make_client(handler) as client:
        client.sessions.cancel(
            _session_model(), summary="  spaced  ", project_key="project-1",
        )

    assert json.loads(calls[0].content) == {"summary": "  spaced  "}


@pytest.mark.parametrize("summary", ["", "   ", None, 7, "x" * 4097])
def test_cancel_refuses_an_unusable_reason_without_calling_out(summary):
    calls, handler = _recorder(_session_body())
    with make_client(handler) as client:
        with pytest.raises(VoscusValidationError):
            client.sessions.cancel(
                _session_model(), summary=summary, project_key="project-1",
            )

    assert calls == [], "a locally invalid request must not reach the server"


def test_cancel_requires_a_session_model_not_a_raw_id():
    calls, handler = _recorder(_session_body())
    with make_client(handler) as client:
        with pytest.raises(VoscusValidationError):
            client.sessions.cancel(SESSION_ID, summary="stop", project_key="project-1")

    assert calls == []


def test_the_client_helper_delegates_to_the_resource():
    calls, handler = _recorder(_session_body(status="cancelled"))
    with make_client(handler) as client:
        client.cancel_session(
            _session_model(), summary="stop", project_key="project-1",
        )

    assert calls[0].url.path == f"/sessions/{SESSION_ID}/cancel"


# --- complete() is deliberately untouched ------------------------------------


@pytest.mark.parametrize(
    "status",
    [SessionStatus.COMPLETED, SessionStatus.CANCELLED, SessionStatus.FAILED],
)
def test_complete_still_patches_for_every_status(status):
    """Not rerouted, and that is the point.

    PATCH and the explicit routes share one completion fingerprint, so routing
    ``complete()`` through the new endpoints would buy no semantics and would
    break this call against a server that predates them.
    """
    calls, handler = _recorder(_session_body(status=status.value, summary="x"))
    with make_client(handler) as client:
        client.sessions.complete(
            _session_model(), status=status, summary="x", project_key="project-1",
        )

    assert calls[0].method == "PATCH"
    assert calls[0].url.path == f"/sessions/{SESSION_ID}"
    assert json.loads(calls[0].content)["status"] == status.value


# --- list: the request -------------------------------------------------------


def test_list_requests_the_sessions_route_with_the_project_key():
    calls, handler = _recorder({"sessions": [_list_item()], "next_cursor": None})
    with make_client(handler) as client:
        client.sessions.list(project_key="project-1")

    assert calls[0].method == "GET"
    assert calls[0].url.path == "/sessions"
    assert calls[0].headers["X-Voscus-Project-Key"] == "project-1"


def test_list_encodes_every_filter_it_is_given():
    calls, handler = _recorder({"sessions": [], "next_cursor": None})
    with make_client(handler) as client:
        client.sessions.list(
            status="active", started_from="2026-01-01T00:00:00+00:00",
            started_to="2026-02-01T00:00:00+00:00",
            ended_from="2026-01-01T00:00:00+00:00",
            ended_to="2026-02-01T00:00:00+00:00",
            limit=25, cursor="v1.abc.def", project_key="project-1",
        )

    params = dict(httpx.QueryParams(calls[0].url.query.decode()))
    assert params == {
        "status": "active",
        "started_from": "2026-01-01T00:00:00+00:00",
        "started_to": "2026-02-01T00:00:00+00:00",
        "ended_from": "2026-01-01T00:00:00+00:00",
        "ended_to": "2026-02-01T00:00:00+00:00",
        "limit": "25",
        "cursor": "v1.abc.def",
    }


def test_list_sends_no_query_string_when_given_no_filters():
    calls, handler = _recorder({"sessions": [], "next_cursor": None})
    with make_client(handler) as client:
        client.sessions.list(project_key="project-1")

    assert calls[0].url.query == b""


def test_list_has_no_agent_id_parameter():
    """Its only outcomes server-side are "no effect" and 400."""
    with pytest.raises(TypeError):
        with make_client(lambda _r: httpx.Response(200, json={"sessions": []})) as client:
            client.sessions.list(agent_id="agent-2", project_key="project-1")


# --- list: the page ----------------------------------------------------------


def test_list_returns_a_page_of_typed_items():
    calls, handler = _recorder(
        {"sessions": [_list_item()], "next_cursor": "v1.next.sig"},
    )
    with make_client(handler) as client:
        page = client.sessions.list(project_key="project-1")

    assert isinstance(page, Page)
    assert page.next_cursor == "v1.next.sig"
    assert page.has_more
    item = page.items[0]
    assert isinstance(item, SessionListItem)
    assert item.session_id == SESSION_ID
    assert item.status is SessionStatus.ACTIVE
    assert calls[0].url.path == "/sessions"


def test_a_finished_traversal_reports_no_next_cursor():
    _calls, handler = _recorder({"sessions": [_list_item()], "next_cursor": None})
    with make_client(handler) as client:
        page = client.sessions.list(project_key="project-1")

    assert page.next_cursor is None
    assert not page.has_more


# --- the model ---------------------------------------------------------------


def test_the_summary_fields_are_parsed():
    item = _parse_item()

    assert (item.run_count, item.active_run_count) == (3, 1)
    assert (item.action_count, item.decision_count) == (12, 12)
    assert item.execution_count == 8
    assert item.final_outcome is None
    assert isinstance(item.active_run, ActiveRun)
    assert item.active_run.run_id == "run-1"
    assert item.active_run.objective == "ship it"
    assert item.active_run.started_at is not None
    assert item.active_run.last_activity_at is not None


def test_a_terminal_session_carries_its_final_outcome():
    item = _parse_item(
        status="completed", final_outcome="completed",
        completed_at="2026-01-02T00:00:00+00:00", active_run=None,
    )

    assert item.final_outcome is SessionStatus.COMPLETED
    assert item.is_terminal
    assert item.active_run is None


def test_counts_absent_from_an_older_server_parse_as_none_not_zero():
    """Absent means "this server does not report it", which is not the same
    claim as "there are none"."""
    payload = _list_item()
    for key in (
        "run_count", "active_run_count", "action_count", "decision_count",
        "execution_count", "final_outcome", "active_run",
    ):
        payload.pop(key)

    item = SessionListItem.from_response(payload, meta=_meta())

    assert item.run_count is None
    assert item.execution_count is None
    assert item.final_outcome is None
    assert item.active_run is None
    # The fields that always existed still parse.
    assert item.session_id == SESSION_ID
    assert item.last_activity_at is not None


@pytest.mark.parametrize(
    "value", [-1, True, False, "3", 1.5, [3]],
)
def test_a_count_that_is_not_a_non_negative_integer_is_refused(value):
    """``bool`` is an ``int`` subclass, so ``True`` would otherwise be 1."""
    with pytest.raises(VoscusValidationError):
        _parse_item(run_count=value)


@pytest.mark.parametrize(
    "active_run",
    [
        {"status": "running"},
        {"run_id": "", "status": "running"},
        {"run_id": "run-1"},
        {"run_id": "run-1", "status": ""},
        "not-an-object",
    ],
)
def test_a_malformed_active_run_is_refused(active_run):
    with pytest.raises(VoscusValidationError):
        _parse_item(active_run=active_run)


def test_an_unknown_final_outcome_is_refused():
    with pytest.raises(VoscusValidationError):
        _parse_item(final_outcome="abandoned")


def test_the_new_models_are_importable_from_the_package_root():
    import voscus_sdk  # pylint: disable=import-outside-toplevel

    assert voscus_sdk.SessionListItem is SessionListItem
    assert voscus_sdk.ActiveRun is ActiveRun
    assert "SessionListItem" in voscus_sdk.__all__
    assert "ActiveRun" in voscus_sdk.__all__


def test_the_list_item_is_not_the_detail_model():
    """Two shapes, deliberately: a list entry has counts and no metadata."""
    assert not hasattr(_parse_item(), "metadata")
    assert not hasattr(_session_model(), "run_count")
