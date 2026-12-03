"""Typed SDK coverage for the production GitHub operation resource."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import make_client
from voscus_sdk.exceptions import VoscusApprovalPendingError, VoscusValidationError
from voscus_sdk.models.github import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)


def _result(operation: str) -> dict:
    return {
        "operation": operation, "repository": "octocat/hello-world",
        "decision": "ALLOW", "action_id": "act_1", "decision_id": "dec_1",
        "approval_id": None, "forwarded": True, "not_forwarded_reason": None,
        "execution_id": "ex_1", "capability_id": "cap_1",
        "execution_status": "succeeded", "github_status_code": 200,
        "github_request_id": "gh_1", "github_result": {"ok": True}, "warnings": [],
        "request_id": "req_1",
    }


@pytest.mark.parametrize(
    "operation,expected",
    [
        (CreatePullRequest(owner="octocat", repository="hello-world", title="T",
                           head="feature", base="main"), "create_pull_request"),
        (UpdatePullRequest(owner="octocat", repository="hello-world", pull_number=1,
                           title="T"), "update_pull_request"),
        (MergePullRequest(owner="octocat", repository="hello-world", pull_number=1,
                          merge_method="squash", expected_head_sha="a" * 40),
         "merge_pull_request"),
        (DeleteBranch(owner="octocat", repository="hello-world", branch="feature",
                      expected_sha="b" * 40), "delete_branch"),
        (UpdateRepositoryContent(owner="octocat", repository="hello-world",
                                 path="README.md", branch="main", message="update",
                                 content=b"new"), "update_repository_content"),
        (TriggerWorkflow(owner="octocat", repository="hello-world", workflow_id="ci.yml",
                         ref="main", inputs={"mode": "safe"}), "trigger_workflow"),
        (CreateRelease(owner="octocat", repository="hello-world", tag_name="v1",
                       target_commitish="main"), "create_release"),
    ],
)
def test_all_typed_operations_use_one_authenticated_bounded_endpoint(operation, expected):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        captured["project"] = request.headers.get("X-Voscus-Project-Key")
        captured["key"] = request.headers.get("Idempotency-Key")
        captured["authorization"] = request.headers.get("Authorization")
        return httpx.Response(200, json=_result(expected))

    with make_client(handler, default_project_key="project-1") as client:
        result = client.github.execute(
            operation, idempotency_key="op-key",
            session_id="session-1", run_id="run-1",
        )

    assert captured["path"] == "/github/operations"
    assert captured["body"]["operation"] == expected
    assert captured["body"]["session_id"] == "session-1"
    assert captured["body"]["run_id"] == "run-1"
    assert captured["project"] == "project-1"
    assert captured["key"] == "op-key"
    assert captured["authorization"] == "Bearer super-secret-agent-key"
    assert result.operation == expected and result.forwarded is True
    assert "token" not in captured["body"] and "url" not in captured["body"]


def test_content_is_base64_encoded_and_repository_is_locally_bounded():
    operation = UpdateRepositoryContent(
        owner="octocat", repository="hello-world", path="README.md", branch="main",
        message="update", content=b"\x00new",
    )
    assert operation.to_payload()["content_base64"] == "AG5ldw=="
    with pytest.raises(VoscusValidationError):
        CreatePullRequest(owner="evil/name", repository="repo", title="T",
                          head="h", base="b").to_payload()


def test_approval_pending_is_not_retried_and_preserves_stable_error_code():
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(409, json={
            "error": {"code": "approval_pending", "message": "Approval is pending"},
            "approval_id": "ap_1", "action_id": "act_1", "decision_id": "dec_1",
            "request_id": "req_1",
        })

    operation = DeleteBranch(
        owner="octocat", repository="hello-world", branch="feature",
        expected_sha="b" * 40,
    )
    with make_client(handler) as client:
        with pytest.raises(VoscusApprovalPendingError) as caught:
            client.github.execute(operation, idempotency_key="same-key")
    assert attempts == 1
    assert caught.value.code == "approval_pending"
    assert caught.value.approval_id == "ap_1"
    assert caught.value.action_id == "act_1"
    assert caught.value.decision_id == "dec_1"
