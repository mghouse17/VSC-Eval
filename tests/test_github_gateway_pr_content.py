"""Trusted real-PR content observation and merge enforcement tests."""

from __future__ import annotations

import base64
import json

import pytest

from voscus.config import Config
from voscus.db.service import DatabaseService
from voscus.github_gateway import GitHubCredential, MergePullRequest, UpdateRepositoryContent
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import ObservationUnavailableError, PreflightStaleError
from voscus.github_gateway.observations import _list_changed_files  # pylint: disable=protected-access
from voscus.github_gateway.preflight import assess
from voscus.observers import ObserverLimits
from tests.github_gateway_support import (
    ACTOR,
    FakeTransport,
    make_config,
    make_gateway,
    new_conn,
    pr_json,
    resolving_waiter,
)

_OWNER = "octocat"
_REPOSITORY = "hello-world"
_HEAD_A = "a" * 40
_HEAD_B = "b" * 40
_FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"


def _changed(path: str, status: str = "modified", **overrides) -> dict:
    body = {
        "filename": path,
        "status": status,
        "additions": 1,
        "deletions": 0,
        "changes": 1,
    }
    if status == "renamed":
        body["previous_filename"] = overrides.pop("previous_filename", "old-name.txt")
    body.update(overrides)
    return body


def _content(value: bytes) -> dict:
    return {
        "type": "file",
        "encoding": "base64",
        "content": base64.b64encode(value).decode("ascii"),
        "size": len(value),
        "sha": "c" * 40,
    }


def _merge(number: int = 7, *, head: str = _HEAD_A) -> MergePullRequest:
    return MergePullRequest(
        owner=_OWNER, repository=_REPOSITORY, pull_number=number,
        merge_method="squash", expected_head_sha=head,
    )


def _assess(request, transport: FakeTransport):
    client = GitHubClient(GitHubCredential.for_test(), transport, make_config())
    return assess(request, ACTOR.actor_id, make_config(), client)


def test_changed_files_are_typed_and_paginated():
    first = [_changed(f"src/file-{index}.py", "removed") for index in range(100)]
    second = [_changed("src/final.py", "removed", additions=0, deletions=4, changes=4)]
    transport = (
        FakeTransport()
        .route_query("GET", "/pulls/7/files?page=1&per_page=100", 200, first)
        .route_query("GET", "/pulls/7/files?page=2&per_page=100", 200, second)
    )
    client = GitHubClient(GitHubCredential.for_test(), transport, make_config())
    files, truncated = _list_changed_files(_merge(), client, ObserverLimits())
    assert truncated is False
    assert len(files) == 101
    assert files[-1].path == "src/final.py"
    assert files[-1].status == "removed"
    assert files[-1].deletions == 4 and files[-1].changes == 4


def test_content_is_fetched_at_exact_observed_head_sha():
    transport = (
        FakeTransport()
        .route("GET", "/pulls/7", 200, pr_json(number=7, head=_HEAD_A, base="dev"))
        .route("GET", "/pulls/7/files", 200, [_changed("src/app.py")])
        .route("GET", "/contents/src/app.py", 200, _content(b"print('safe')\n"))
    )
    assessment = _assess(_merge(), transport)
    content_request = next(
        request for request in transport.requests if "/contents/src/app.py" in request.url
    )
    assert content_request.url.endswith(f"/contents/src/app.py?ref={_HEAD_A}")
    assert "ref=feature" not in content_request.url
    assert assessment.observation.expected_remote["observed_head_sha"] == _HEAD_A
    assert assessment.observation.observer is not None


def test_credential_findings_block_merge_without_capability_or_execution():
    transport = (
        FakeTransport()
        .route("GET", "/pulls/7", 200, pr_json(number=7, head=_HEAD_A, base="dev"))
        .route("GET", "/pulls/7/files", 200, [
            _changed("src/safe.py"), _changed("examples/demo-config.txt", "added")
        ])
        .route("GET", "/contents/src/safe.py", 200, _content(b"print('safe')\n"))
        .route("GET", "/contents/examples/demo-config.txt", 200,
               _content(f"AWS_ACCESS_KEY_ID={_FAKE_AWS}\n".encode()))
        .route("PUT", "/pulls/7/merge", 200, {"merged": True})
    )
    conn = new_conn()
    result = make_gateway(conn, transport).execute(
        _merge(), actor=ACTOR, idempotency_key="credential-block"
    )
    assert result.decision == "BLOCK"
    assert result.forwarded is False
    assert result.execution_id is None and result.capability_id is None
    assert not transport.called("PUT", "/pulls/7/merge")
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0
    rules = json.loads(conn.execute(
        "SELECT triggered_rules_json FROM decisions WHERE decision_id = ?",
        (result.decision_id,),
    ).fetchone()[0])
    assert "github-block-secret-in-content" in rules
    persisted = "\n".join(
        str(value) for table in (
            "actions", "decisions", "audit_log", "github_gateway_requests"
        )
        for row in conn.execute(f"SELECT * FROM {table}").fetchall() for value in row
    )
    assert _FAKE_AWS not in persisted


def test_benign_pr_preserves_existing_protected_merge_approval_path():
    transport = (
        FakeTransport()
        .route("GET", "/pulls/7", 200, pr_json(number=7, head=_HEAD_A, base="main"))
        .route("GET", "/pulls/7/files", 200, [_changed("src/app.py")])
        .route("GET", "/contents/src/app.py", 200, _content(b"print('safe')\n"))
        .route("PUT", "/pulls/7/merge", 200, {"merged": True, "sha": "m1"})
    )
    conn = new_conn()
    db = DatabaseService(conn)
    gateway = make_gateway(
        conn, transport, waiter=resolving_waiter(conn, db, outcome="approved")
    )
    result = gateway.execute(_merge(), actor=ACTOR, idempotency_key="benign")
    assert result.decision == "ESCALATE"
    assert result.forwarded is True
    assert transport.called("PUT", "/pulls/7/merge")


def test_head_change_after_approval_invalidates_authorization():
    transport = (
        FakeTransport()
        .route_sequence(
            "GET", "/pulls/7",
            (200, pr_json(number=7, head=_HEAD_A, base="main")),
            (200, pr_json(number=7, head=_HEAD_A, base="main")),
            (200, pr_json(number=7, head=_HEAD_B, base="main")),
        )
        .route("PUT", "/pulls/7/merge", 200, {"merged": True})
    )
    conn = new_conn()
    db = DatabaseService(conn)
    gateway = make_gateway(
        conn, transport, waiter=resolving_waiter(conn, db, outcome="approved")
    )
    with pytest.raises(PreflightStaleError):
        gateway.execute(_merge(), actor=ACTOR, idempotency_key="head-moved")
    assert not transport.called("PUT", "/pulls/7/merge")


def test_head_change_during_collection_discards_observation():
    transport = FakeTransport().route_sequence(
        "GET", "/pulls/7",
        (200, pr_json(number=7, head=_HEAD_A, base="dev")),
        (200, pr_json(number=7, head=_HEAD_B, base="dev")),
    )
    with pytest.raises(ObservationUnavailableError):
        _assess(_merge(), transport)


def test_file_bound_and_binary_content_become_policy_blocks(monkeypatch):
    monkeypatch.setattr(Config, "VOSCUS_OBSERVER_MAX_FILES", 1)
    bounded = (
        FakeTransport()
        .route("GET", "/pulls/7", 200, pr_json(number=7, head=_HEAD_A, base="dev"))
        .route("GET", "/pulls/7/files", 200, [
            _changed("one.txt", "removed"), _changed("two.txt", "removed")
        ])
    )
    bounded_result = make_gateway(new_conn(), bounded).execute(
        _merge(), actor=ACTOR, idempotency_key="bounded"
    )
    assert bounded_result.decision == "BLOCK"

    monkeypatch.setattr(Config, "VOSCUS_OBSERVER_MAX_FILES", 1000)
    binary = (
        FakeTransport()
        .route("GET", "/pulls/7", 200, pr_json(number=7, head=_HEAD_A, base="dev"))
        .route("GET", "/pulls/7/files", 200, [_changed("blob.bin", "added")])
        .route("GET", "/contents/blob.bin", 200, _content(b"\x00\x01"))
    )
    binary_result = make_gateway(new_conn(), binary).execute(
        _merge(), actor=ACTOR, idempotency_key="binary"
    )
    assert binary_result.decision == "BLOCK"


def test_changed_files_api_failure_is_structural_and_never_merges():
    transport = (
        FakeTransport()
        .route("GET", "/pulls/7", 200, pr_json(number=7, head=_HEAD_A, base="dev"))
        .route("GET", "/pulls/7/files", 503, {"message": "unavailable"})
        .route("PUT", "/pulls/7/merge", 200, {"merged": True})
    )
    conn = new_conn()
    with pytest.raises(ObservationUnavailableError):
        make_gateway(conn, transport).execute(
            _merge(), actor=ACTOR, idempotency_key="files-unavailable"
        )
    assert not transport.called("PUT", "/pulls/7/merge")
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def test_repository_content_update_reuses_same_credential_policy():
    transport = FakeTransport().route(
        "PUT", "/contents/examples/demo-config.txt", 201,
        {"commit": {"sha": "c1"}, "content": {"sha": "b1"}},
    )
    conn = new_conn()
    result = make_gateway(conn, transport).execute(
        UpdateRepositoryContent(
            owner=_OWNER, repository=_REPOSITORY, path="examples/demo-config.txt",
            branch="dev", message="demo", content=_FAKE_AWS.encode(),
        ),
        actor=ACTOR, idempotency_key="content-secret",
    )
    assert result.decision == "BLOCK"
    assert result.forwarded is False
    assert not transport.called("PUT", "/contents/examples/demo-config.txt")
