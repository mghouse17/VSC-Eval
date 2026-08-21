"""Typed SDK coverage for guarded filesystem, shell, and Git resources."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import make_client
from voscus_sdk.exceptions import VoscusApprovalPendingError
from voscus_sdk.models.guarded import (
    FilesystemRead,
    FilesystemWrite,
    GitCommit,
    GitPush,
    GitStage,
    ShellRun,
)


def test_typed_git_sdk_contract_exposes_only_stage_commit_and_push_requests():
    stage = GitStage(paths=("src/app.py",))
    commit = GitCommit(message="message")
    push = GitPush(remote="origin", source_ref="main", destination_ref="main")
    assert {stage.to_payload()["operation"], commit.to_payload()["operation"],
            push.to_payload()["operation"]} == {
        "stage",
        "commit",
        "push",
    }


def test_all_guarded_namespaces_use_authenticated_project_scoped_endpoints():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        requests.append((request, body))
        common = {"operation_id": "op-1", "decision": "ALLOW", "warnings": [],
                  "request_id": "req-1"}
        if request.url.path == "/filesystem/operations":
            return httpx.Response(200, json={**common, "operation": body["operation"],
                                             "source": body["path"], "destination": None,
                                             "content_base64": "aGk="})
        if request.url.path == "/shell/operations":
            return httpx.Response(200, json={**common, "public_outcome": "succeeded",
                                             "exit_code": 0, "timed_out": False})
        return httpx.Response(200, json={**common, "operation": body["operation"],
                                         "public_outcome": "succeeded",
                                         "head_before": "a", "head_after": "b"})

    with make_client(handler, default_project_key="project-1") as client:
        read = client.filesystem.execute(FilesystemRead(path="a.txt"),
                                         idempotency_key="fs-key",
                                         session_id="session-1", run_id="run-1")
        shell = client.shell.execute(ShellRun(executable="tool", arguments=("arg",)),
                                     idempotency_key="shell-key",
                                     session_id="session-1", run_id="run-1")
        git = client.git.execute(
            GitCommit(message="message"), idempotency_key="git-key",
            session_id="session-1", run_id="run-1",
        )

    assert read.content == b"hi" and shell.exit_code == 0 and git.head_after == "b"
    assert [item[0].url.path for item in requests] == [
        "/filesystem/operations", "/shell/operations", "/git/operations"]
    assert all(item[0].headers["X-Voscus-Project-Key"] == "project-1" for item in requests)
    assert all(item[0].headers["Authorization"] == "Bearer super-secret-agent-key"
               for item in requests)
    assert all(item[1]["session_id"] == "session-1" and item[1]["run_id"] == "run-1"
               for item in requests)


def test_sdk_encodes_ephemeral_bytes_without_server_configuration_fields():
    write = FilesystemWrite(path="a.bin", content=b"\x00secret", overwrite=True)
    shell = ShellRun(executable="tool", stdin=b"\x00input", stdin_secret=True)
    assert write.to_payload()["content_base64"] == "AHNlY3JldA=="
    assert shell.to_payload()["stdin"] == {
        "mode": "bytes", "data_base64": "AGlucHV0", "secret": True}
    assert "workspace_root" not in write.to_payload()
    assert "policy" not in shell.to_payload()


def test_guarded_approval_pending_uses_typed_sdk_error_without_retry():
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(409, json={
            "error": {"code": "approval_pending", "message": "Approval required"},
            "approval_id": "approval-1", "request_id": "request-1",
        })

    with make_client(handler) as client:
        with pytest.raises(VoscusApprovalPendingError) as caught:
            client.filesystem.execute(FilesystemRead(path="a.txt"),
                                      idempotency_key="same-key")
    assert attempts == 1
    assert caught.value.approval_id == "approval-1"
