"""Operator Projects resource: what actually reaches the wire.

The SDK had no Projects coverage at all, which is how ``update()`` shipped
unable to express one of the three states ``PATCH /projects/{id}`` accepts. Every
case here asserts on the **request** rather than on a parsed response, because
the defect was never visible in what came back — it was a field the client
declined to send.

The state that matters is the middle one:

    update(pid, name="x")           description absent -- leave it alone
    update(pid, description=None)   "description": null -- clear it
    update(pid, description="text") "description": "text"

``None`` is a value here, not an absence, so the resource needs a sentinel to
tell the two apart. A test that only checked "the string is sent" would pass
against the broken version.
"""

from __future__ import annotations

import json

import httpx
import pytest

from voscus_sdk import VoscusOperatorClient
from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta
from voscus_sdk.models.projects import Project

PROJECT_ID = "01a0369e-a164-7b22-9e06-962b736ef834"


def _project_body(**overrides):
    body = {
        "project_id": PROJECT_ID,
        "project_keys": ["acme"],
        "name": "Acme",
        "description": "the acme repo",
        "status": "active",
        "created_by": "operator-alice",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
        "metadata": {},
        "request_id": "req-1",
    }
    body.update(overrides)
    return body


def _client(handler):
    return VoscusOperatorClient(
        operator_key="operator-secret", base_url="https://voscus.test",
        transport=httpx.MockTransport(handler),
    )


def _recorder(response_body=None):
    """A handler that records every request it sees."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=response_body or _project_body())

    return calls, handler


# --- update: the three description states -----------------------------------


def test_update_omitting_description_leaves_the_field_out_of_the_body():
    calls, handler = _recorder()
    with _client(handler) as client:
        client.projects.update(PROJECT_ID, name="Renamed")

    body = json.loads(calls[0].content)
    assert body == {"name": "Renamed"}
    assert "description" not in body, (
        "an omitted description must not reach the wire at all -- sending null "
        "would clear a field the caller never mentioned"
    )


def test_update_sends_explicit_null_to_clear_a_description():
    """The state the pre-sentinel client could not express.

    ``PATCH /projects/{id}`` accepts JSON null through ``_optional_string`` to
    clear the field. Gating on ``if description is not None`` made that
    unreachable from the SDK, with the docstring pointing at a "fields-style raw
    access" escape hatch that does not exist.
    """
    calls, handler = _recorder(_project_body(description=None))
    with _client(handler) as client:
        project = client.projects.update(PROJECT_ID, description=None)

    body = json.loads(calls[0].content)
    assert body == {"description": None}
    assert "description" in body, "explicit None must be sent, not dropped"
    assert project.description is None


def test_update_sends_a_string_description_unchanged():
    calls, handler = _recorder()
    with _client(handler) as client:
        client.projects.update(PROJECT_ID, description="documented")

    assert json.loads(calls[0].content) == {"description": "documented"}


def test_update_sends_the_patch_to_the_right_path_and_method():
    calls, handler = _recorder()
    with _client(handler) as client:
        client.projects.update(PROJECT_ID, name="Renamed")

    assert calls[0].method == "PATCH"
    assert calls[0].url.path == f"/projects/{PROJECT_ID}"
    assert calls[0].headers["X-Voscus-Admin-Key"] == "operator-secret"


@pytest.mark.parametrize("bad", [123, 1.5, True, [], {}, object()])
def test_update_rejects_a_non_string_non_null_description_without_calling_out(bad):
    """Validation happens client-side, so a bad value never leaves the process.

    Asserting no request was issued is the point: a client that sent it and let
    the server refuse would still "raise", and the test would pass while the
    contract had moved.
    """
    calls, handler = _recorder()
    with _client(handler) as client:
        with pytest.raises(VoscusValidationError, match="description must be a string or null"):
            client.projects.update(PROJECT_ID, description=bad)

    assert calls == [], "an invalid argument must not reach the wire"


def test_update_still_refuses_a_call_that_would_change_nothing():
    calls, handler = _recorder()
    with _client(handler) as client:
        with pytest.raises(VoscusValidationError, match="at least one of"):
            client.projects.update(PROJECT_ID)

    assert calls == []


def test_update_clearing_a_description_is_not_an_empty_payload():
    """``description=None`` must satisfy the "at least one field" guard.

    The guard tests the payload, and ``{"description": None}`` is a non-empty
    payload -- so clearing a description is a legitimate lone edit. If the guard
    were written against the arguments instead, this would raise.
    """
    calls, handler = _recorder(_project_body(description=None))
    with _client(handler) as client:
        client.projects.update(PROJECT_ID, description=None)

    assert len(calls) == 1


def test_update_can_clear_a_description_alongside_other_fields():
    calls, handler = _recorder(_project_body(description=None, name="Renamed"))
    with _client(handler) as client:
        client.projects.update(PROJECT_ID, name="Renamed", description=None, metadata={"a": 1})

    assert json.loads(calls[0].content) == {
        "name": "Renamed", "description": None, "metadata": {"a": 1},
    }


def test_update_rejects_an_empty_name_before_calling_out():
    calls, handler = _recorder()
    with _client(handler) as client:
        with pytest.raises(VoscusValidationError, match="name must be a non-empty string"):
            client.projects.update(PROJECT_ID, name="   ")

    assert calls == []


# --- archive: bodyless, by construction -------------------------------------


def test_archive_posts_to_the_archive_path_with_an_empty_body():
    """The server now refuses any body on this endpoint, so the client must send
    none. httpx omits the body entirely when ``json`` is None, which is what
    makes the resource's bare ``request("POST", path)`` correct rather than
    accidental -- pinned here so a later 'tidy-up' passing ``json={}`` fails."""
    calls, handler = _recorder(_project_body(status="archived"))
    with _client(handler) as client:
        project = client.projects.archive(PROJECT_ID)

    assert calls[0].method == "POST"
    assert calls[0].url.path == f"/projects/{PROJECT_ID}/archive"
    assert calls[0].content == b"", "archive must send no request body"
    assert project.status == "archived"


def test_archive_carries_the_operator_credential():
    calls, handler = _recorder(_project_body(status="archived"))
    with _client(handler) as client:
        client.projects.archive(PROJECT_ID)

    assert calls[0].headers["X-Voscus-Admin-Key"] == "operator-secret"
    assert "Authorization" not in calls[0].headers


# --- create/get/list, previously untested -----------------------------------


def test_create_omits_optional_fields_it_was_not_given():
    calls, handler = _recorder()
    with _client(handler) as client:
        client.projects.create(project_key="acme", name="Acme")

    body = json.loads(calls[0].content)
    assert body == {"project_key": "acme", "name": "Acme"}
    assert calls[0].headers["Idempotency-Key"], "creation is idempotent and must carry a key"


def test_get_and_list_use_the_documented_paths():
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path == "/projects" and not request.url.params.get("limit"):
            return httpx.Response(200, json={"projects": [_project_body()]})
        if request.url.path == "/projects":
            return httpx.Response(200, json={"projects": []})
        return httpx.Response(200, json=_project_body())

    with _client(handler) as client:
        client.projects.get(PROJECT_ID)
        client.projects.list()
        client.projects.list(limit=10, offset=5)

    assert calls[0].url.path == f"/projects/{PROJECT_ID}"
    assert calls[1].url.path == "/projects"
    assert calls[2].url.params["limit"] == "10"
    assert calls[2].url.params["offset"] == "5"


def test_list_parses_project_counts_when_the_server_supplies_them():
    body = _project_body(session_count=2, run_count=3, action_count=5)
    with _client(lambda _request: httpx.Response(200, json={"projects": [body]})) as client:
        project = client.projects.list()[0]

    assert (project.session_count, project.run_count, project.action_count) == (2, 3, 5)


def test_project_counts_are_none_on_detail_or_an_older_server():
    with _client(lambda _request: httpx.Response(200, json=_project_body())) as client:
        project = client.projects.get(PROJECT_ID)

    assert project.session_count is None
    assert project.run_count is None
    assert project.action_count is None


@pytest.mark.parametrize("bad", [-1, True, 1.5, "1", [], {}])
@pytest.mark.parametrize("field", ["session_count", "run_count", "action_count"])
def test_project_counts_must_be_strict_non_negative_integers(field, bad):
    body = _project_body(**{field: bad})
    meta = ResponseMeta(
        request_id="req-1", idempotency_key=None, status_code=200, raw=body,
    )

    with pytest.raises(VoscusValidationError, match=field):
        Project.from_response(body, meta=meta)
