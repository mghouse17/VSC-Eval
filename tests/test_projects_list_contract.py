"""Cross-cutting contract for the operator Project collection read."""

from __future__ import annotations

import sqlite3
from uuid import UUID

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from tests.query_count_support import count_queries
from voscus.app import create_app
from voscus.config import Config
from voscus.db.project_service import ProjectOperatorReads, ProjectService
from voscus.domain_model.common import DomainModelError


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_AGENT_KEYS = {"agent-secret": "agent-1"}
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    ProjectService(app.config["VOSCUS_DB_SERVICE"].connection).create_project(
        project_key="alpha", name="Alpha", owner="operator-alice",
        operation_key="seed-alpha",
    )
    return app


def _admin(**extra):
    return {"X-Voscus-Admin-Key": ADMIN_KEY, **extra}


@pytest.mark.parametrize(("headers", "code"), [
    ({}, "missing_admin_key"),
    ({"X-Voscus-Admin-Key": "wrong"}, "invalid_admin_key"),
    ({"X-Voscus-Admin-Key": "agent-secret"}, "invalid_admin_key"),
])
@pytest.mark.parametrize("query", [
    "/projects?pagination=cursor&colour=blue",
    "/projects?cursor=v1.tampered.signature",
])
def test_authentication_precedes_query_and_cursor_parsing_with_no_sql(
    app, headers, code, query,
):
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    response, log = count_queries(
        conn, lambda: app.test_client().get(query, headers=headers),
    )

    assert response.status_code in (401, 403)
    assert response.get_json()["error"]["code"] == code
    assert log == []


def test_a_valid_cursor_is_not_authority(app):
    client = app.test_client()
    token = client.get(
        "/projects?pagination=cursor&limit=1", headers=_admin(),
    ).get_json().get("next_cursor")
    # One seeded Project has no continuation. Add another and mint a real token.
    ProjectService(app.config["VOSCUS_DB_SERVICE"].connection).create_project(
        project_key="beta", name="Beta", owner="operator-alice",
        operation_key="seed-beta",
    )
    token = client.get(
        "/projects?pagination=cursor&limit=1", headers=_admin(),
    ).get_json()["next_cursor"]

    missing = client.get(f"/projects?cursor={token}")
    agent = client.get(
        f"/projects?cursor={token}",
        headers={"X-Voscus-Admin-Key": "agent-secret"},
    )

    assert missing.status_code == 401
    assert missing.get_json()["error"]["code"] == "missing_admin_key"
    assert agent.status_code == 403
    assert agent.get_json()["error"]["code"] == "invalid_admin_key"


def test_database_configuration_is_checked_before_offset_filter_parsing(app):
    app.config["VOSCUS_DB_SERVICE"] = None

    response = app.test_client().get(
        "/projects?status=active&limit=0", headers=_admin(),
    )

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "db_not_configured"


@pytest.mark.parametrize(("path", "code"), [
    ("/projects", None),
    ("/projects?status=active", "invalid_request"),
    ("/projects?pagination=cursor&limit=0", "invalid_pagination"),
    ("/projects?pagination=cursor&activity_from=x", "unsupported_filter"),
    ("/projects?cursor=tampered", "invalid_cursor"),
])
def test_valid_request_id_is_preserved_on_success_and_query_errors(app, path, code):
    request_id = "caller-project-list-123"
    response = app.test_client().get(
        path, headers=_admin(**{"X-Request-ID": request_id}),
    )

    assert response.get_json()["request_id"] == request_id
    if code is not None:
        assert response.get_json()["error"]["code"] == code


@pytest.mark.parametrize(("error", "status", "code"), [
    (RuntimeError("forced"), 500, "internal_error"),
    (DomainModelError("corrupt stored project"), 500, "internal_error"),
    (sqlite3.OperationalError("forced"), 503, "project_persistence_unavailable"),
])
def test_request_id_survives_repository_faults(app, monkeypatch, error, status, code):
    def fail(_self, *, limit=50, offset=0):  # pylint: disable=unused-argument
        raise error

    monkeypatch.setattr(ProjectOperatorReads, "list_projects", fail)
    request_id = "caller-fault-123"
    response = app.test_client().get(
        "/projects", headers=_admin(**{"X-Request-ID": request_id}),
    )

    assert response.status_code == status
    assert response.get_json()["error"]["code"] == code
    assert response.get_json()["request_id"] == request_id


def test_malformed_request_id_is_replaced_with_a_fresh_one(app):
    malformed = "x" * 129
    response = app.test_client().get(
        "/projects", headers=_admin(**{"X-Request-ID": malformed}),
    )
    body = response.get_json()

    assert response.status_code == 400
    assert body["error"]["code"] == "invalid_request_id"
    assert body["request_id"] != malformed
    UUID(body["request_id"])


@pytest.mark.parametrize("query", ["", "?pagination=cursor"])
def test_project_listing_is_read_only_in_both_modes(app, query):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    before_changes = conn.total_changes
    before_audit = conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
    traced = []
    conn.set_trace_callback(traced.append)
    try:
        response = app.test_client().get(f"/projects{query}", headers=_admin())
    finally:
        conn.set_trace_callback(None)

    assert response.status_code == 200
    assert conn.total_changes == before_changes
    assert conn.in_transaction is False
    assert conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"] == before_audit
    forbidden = ("BEGIN", "COMMIT", "INSERT", "UPDATE", "DELETE")
    assert not [sql for sql in traced if sql.lstrip().upper().startswith(forbidden)]


def test_list_reads_do_not_consume_or_pollute_write_idempotency(app):
    client = app.test_client()
    headers = _admin(**{"Idempotency-Key": "shared-k"})
    body = {"project_key": "created", "name": "Created"}
    created = client.post("/projects", json=body, headers=headers)

    listed = client.get("/projects", headers=headers)
    replayed = client.post("/projects", json=body, headers=headers)
    conflict = client.post(
        "/projects", json={"project_key": "other", "name": "Other"},
        headers=headers,
    )

    assert created.status_code == 201
    assert listed.status_code == 200
    assert replayed.status_code == 200
    assert replayed.get_json()["project_id"] == created.get_json()["project_id"]
    assert conflict.status_code == 409
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"


def test_offset_contract_keeps_fields_and_page_semantics_with_additive_counts(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    for index in range(3):
        ProjectService(conn).create_project(
            project_key=f"extra-{index}", name=f"Extra {index}",
            owner="operator-alice", operation_key=f"extra-op-{index}",
        )
    client = app.test_client()
    first = client.get("/projects?limit=2&offset=0", headers=_admin()).get_json()
    second = client.get("/projects?limit=2&offset=2", headers=_admin()).get_json()

    old_fields = {
        "project_id", "project_keys", "name", "description", "status",
        "created_by", "created_at", "updated_at", "metadata", "request_id",
    }
    count_fields = {"session_count", "run_count", "action_count"}
    assert set(first["projects"][0]) == old_fields | count_fields
    assert not ({item["project_id"] for item in first["projects"]}
                & {item["project_id"] for item in second["projects"]})
