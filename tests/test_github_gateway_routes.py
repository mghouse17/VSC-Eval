"""Authenticated production HTTP composition for typed GitHub operations."""

from __future__ import annotations

import base64

import pytest

from voscus.agent_runtime.errors import ApprovalPendingError
from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway.models import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubGatewayResult,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.github_gateway.service import GitHubGateway
from voscus.github_gateway.recovery import GitHubEvidenceVerifier

HEADERS = {"X-Voscus-API-Key": "agent-key", "Idempotency-Key": "github-op-1"}


class _Gateway:
    def __init__(self, *, pending: bool = False) -> None:
        self.calls = []
        self.pending = pending

    def execute(self, operation, **kwargs):
        self.calls.append((operation, kwargs))
        if self.pending:
            raise ApprovalPendingError(
                action_id="act_1", decision_id="dec_1", approval_id="ap_1",
            )
        return GitHubGatewayResult(
            request_id="gateway-request", operation=operation.operation.value,
            repository=f"{operation.owner}/{operation.repository}", decision="ALLOW",
            action_id="act_1", decision_id="dec_1", approval_id=None,
            forwarded=True, execution_id="ex_1", capability_id="cap_1",
            execution_status=ExecutionStatus.SUCCEEDED, github_status_code=200,
            github_request_id="gh_req_1", github_result={"ok": True},
        )


def _app(gateway):
    class RouteConfig(Config):
        TESTING = True
        VOSCUS_AGENT_KEYS = {"agent-key": "agent-1"}
        VOSCUS_DB_PATH = ":memory:"
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_GITHUB_GATEWAY = gateway

    app = create_app(RouteConfig)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1",))
    return app


@pytest.mark.parametrize(
    "body,expected_type",
    [
        ({
            "operation": "create_pull_request", "repository": "octocat/hello-world",
            "title": "Title", "head": "feature", "base": "dev",
        }, CreatePullRequest),
        ({
            "operation": "update_pull_request", "repository": "octocat/hello-world",
            "pull_number": 4, "title": "Updated",
        }, UpdatePullRequest),
        ({
            "operation": "merge_pull_request", "repository": "octocat/hello-world",
            "pull_number": 4, "merge_method": "squash", "expected_head_sha": "a" * 40,
        }, MergePullRequest),
        ({
            "operation": "delete_branch", "repository": "octocat/hello-world",
            "branch": "feature", "expected_sha": "b" * 40,
        }, DeleteBranch),
        ({
            "operation": "update_repository_content",
            "repository": "octocat/hello-world", "path": "README.md", "branch": "dev",
            "message": "update", "content_base64": base64.b64encode(b"new").decode(),
        }, UpdateRepositoryContent),
        ({
            "operation": "trigger_workflow", "repository": "octocat/hello-world",
            "workflow_id": "ci.yml", "ref": "dev", "inputs": {"mode": "safe"},
        }, TriggerWorkflow),
        ({
            "operation": "create_release", "repository": "octocat/hello-world",
            "tag_name": "candidate", "target_commitish": "dev", "prerelease": True,
        }, CreateRelease),
    ],
)
def test_all_typed_operations_reach_gateway_with_authenticated_scope(body, expected_type):
    gateway = _Gateway()
    client = _app(gateway).test_client()
    response = client.post(
        "/github/operations", json=body,
        headers={**HEADERS, "X-Voscus-Project-ID": "project-1"},
    )
    assert response.status_code == 200
    operation, kwargs = gateway.calls[0]
    assert isinstance(operation, expected_type)
    assert kwargs["actor"].actor_id == "agent-1"
    assert kwargs["idempotency_key"] == "github-op-1"
    assert kwargs["project_id"] == "project-1"
    assert kwargs["wait_for_approval"] is False
    if isinstance(operation, UpdateRepositoryContent):
        assert operation.content == b"new"


def test_route_requires_auth_gateway_and_operation_key():
    gateway = _Gateway()
    app = _app(gateway)
    client = app.test_client()
    body = {
        "operation": "delete_branch", "repository": "octocat/hello-world",
        "branch": "feature", "expected_sha": "b" * 40,
    }
    assert client.post("/github/operations", json=body).status_code == 401
    missing_key = client.post(
        "/github/operations", json=body, headers={"X-Voscus-API-Key": "agent-key"},
    )
    assert missing_key.status_code == 400
    assert missing_key.get_json()["error"]["code"] == "idempotency_key_required"

    app.config["VOSCUS_GITHUB_GATEWAY"] = None
    unavailable = client.post("/github/operations", json=body, headers=HEADERS)
    assert unavailable.status_code == 503
    assert unavailable.get_json()["error"]["code"] == "github_gateway_unavailable"


def test_caller_credentials_urls_and_unknown_fields_are_rejected_before_gateway():
    gateway = _Gateway()
    client = _app(gateway).test_client()
    response = client.post(
        "/github/operations",
        json={
            "operation": "create_pull_request", "repository": "octocat/hello-world",
            "title": "Title", "head": "feature", "base": "dev",
            "token": "caller-secret", "url": "https://evil.example",
            "secret_detected": False,
        },
        headers=HEADERS,
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"
    assert not gateway.calls
    assert "caller-secret" not in str(response.get_json())


def test_escalation_returns_persisted_approval_link_without_waiting():
    gateway = _Gateway(pending=True)
    client = _app(gateway).test_client()
    response = client.post(
        "/github/operations",
        json={
            "operation": "delete_branch", "repository": "octocat/hello-world",
            "branch": "feature", "expected_sha": "b" * 40,
        },
        headers=HEADERS,
    )
    assert response.status_code == 409
    body = response.get_json()
    assert body["error"]["code"] == "approval_pending"
    assert body["approval_id"] == "ap_1"
    assert body["action_id"] == "act_1" and body["decision_id"] == "dec_1"


def test_github_operation_propagates_authenticated_lifecycle_linkage():
    gateway = _Gateway()
    app = _app(gateway)
    client = app.test_client()
    session = client.post(
        "/sessions", json={"agent_name": "production-agent"},
        headers={**HEADERS, "Idempotency-Key": "session-key",
                 "X-Voscus-Project-ID": "project-1"},
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs",
        json={"objective": "full production workflow"},
        headers={**HEADERS, "Idempotency-Key": "run-key",
                 "X-Voscus-Project-ID": "project-1"},
    ).get_json()
    response = client.post(
        "/github/operations",
        json={
            "operation": "create_pull_request",
            "repository": "octocat/hello-world", "title": "Title",
            "head": "feature", "base": "dev",
            "session_id": session["session_id"], "run_id": run["run_id"],
        },
        headers={**HEADERS, "X-Voscus-Project-ID": "project-1"},
    )
    assert response.status_code == 200
    kwargs = gateway.calls[0][1]
    assert kwargs["session_id"] == session["session_id"]
    assert kwargs["run_id"] == run["run_id"]
    assert kwargs["lifecycle_project_id"]


def test_application_composes_real_gateway_only_with_server_credential_and_allowlist():
    class ProductionConfig(Config):
        TESTING = True
        VOSCUS_AGENT_KEYS = {"agent-key": "agent-1"}
        VOSCUS_DB_PATH = ":memory:"
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_GITHUB_TOKEN = "server-owned-test-token"
        VOSCUS_GITHUB_ALLOWED_REPOSITORIES = "octocat/hello-world"

    app = create_app(ProductionConfig)
    try:
        assert isinstance(app.config["VOSCUS_GITHUB_GATEWAY"], GitHubGateway)
        assert isinstance(
            app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"], GitHubEvidenceVerifier,
        )
        assert app.config["VOSCUS_GITHUB_TRANSPORT"] is (
            app.config["VOSCUS_GITHUB_RECOVERY_TRANSPORT"]
        )
        assert "server-owned-test-token" not in repr(
            app.config["VOSCUS_GITHUB_GATEWAY"]
        )
    finally:
        app.config["VOSCUS_GITHUB_TRANSPORT"].close()
