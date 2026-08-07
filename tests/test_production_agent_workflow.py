"""Production workflow orchestration remains resumable across approval pauses."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import production_agent_workflow as workflow
from voscus_sdk import (
    RunStatus, SessionStatus, VoscusApprovalPendingError, VoscusConflictError,
)


class _Resource:
    def __init__(self, execute):
        self.execute = execute


class FakeWorkflowClient:
    """Stateful public-SDK stand-in; no server implementation is imported by runner."""

    calls: list[tuple[str, str]] = []
    run_status = RunStatus.RUNNING
    session_status = SessionStatus.ACTIVE
    approval_outcome = "approved"

    def __init__(self, **_kwargs):
        self.filesystem = _Resource(self._filesystem)
        self.shell = _Resource(self._shell)
        self.git = _Resource(self._git)
        self.github = _Resource(self._github)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    @classmethod
    def _record(cls, stage, key):
        cls.calls.append((stage, key))

    def start_session(self, *, idempotency_key, **_kwargs):
        self._record("session", idempotency_key)
        return SimpleNamespace(session_id="session-1", status=self.session_status)

    def start_run(self, *, idempotency_key, **_kwargs):
        self._record("run", idempotency_key)
        return SimpleNamespace(run_id="run-1", status=self.run_status)

    def _filesystem(self, operation, *, idempotency_key, **linkage):
        self._record("filesystem", idempotency_key)
        assert linkage == {"session_id": "session-1", "run_id": "run-1"}
        content = getattr(operation, "content", None)
        if content is None:
            content = b'"""Change produced by the contained production workflow."""\nprint("ok")\n'
        return SimpleNamespace(operation_id="filesystem-1", content=content)

    def _shell(self, operation, *, idempotency_key, **linkage):
        self._record("shell", idempotency_key)
        assert linkage == {"session_id": "session-1", "run_id": "run-1"}
        if operation.approval_id is None:
            raise VoscusApprovalPendingError("pending", approval_id="shell-approval")
        if self.approval_outcome == "rejected":
            raise VoscusConflictError(
                "rejected", status_code=409, code="execution_rejected",
            )
        return SimpleNamespace(operation_id="shell-1", public_outcome="succeeded")

    def _git(self, operation, *, idempotency_key, **linkage):
        stage = operation.to_payload()["operation"]
        self._record(stage, idempotency_key)
        assert linkage == {"session_id": "session-1", "run_id": "run-1"}
        if stage == "stage" and operation.approval_id is None:
            raise VoscusApprovalPendingError("pending", approval_id="stage-approval")
        return SimpleNamespace(
            operation_id=f"{stage}-1",
            head_after="a" * 40 if stage == "push" else None,
        )

    def _github(self, _operation, *, idempotency_key, **linkage):
        self._record("github", idempotency_key)
        assert linkage == {"session_id": "session-1", "run_id": "run-1"}
        assert _operation.expected_head_sha == "a" * 40
        return SimpleNamespace(action_id="action-1", decision_id="decision-1",
                               execution_id="execution-1", execution_status="succeeded")

    def complete_run(self, run, *, idempotency_key, **_kwargs):
        self._record("run-complete", idempotency_key)
        return SimpleNamespace(run_id=run.run_id, status=RunStatus.SUCCEEDED)

    def complete_session(self, session, *, idempotency_key, **_kwargs):
        self._record("session-complete", idempotency_key)
        return SimpleNamespace(session_id=session.session_id, status=SessionStatus.COMPLETED)


@pytest.fixture(autouse=True)
def workflow_environment(tmp_path, monkeypatch):
    key = tmp_path / "agent-key"
    key.write_text("agent-secret", encoding="utf-8")
    values = {
        "VOSCUS_API_URL": "https://voscus.test",
        "VOSCUS_PROJECT_ID": "project-1",
        "VOSCUS_AGENT_API_KEY_FILE": str(key),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("VOSCUS_SHELL_APPROVAL_ID", raising=False)
    monkeypatch.delenv("VOSCUS_STAGE_APPROVAL_ID", raising=False)
    monkeypatch.setattr(workflow, "VoscusClient", FakeWorkflowClient)
    FakeWorkflowClient.calls = []
    FakeWorkflowClient.run_status = RunStatus.RUNNING
    FakeWorkflowClient.session_status = SessionStatus.ACTIVE
    FakeWorkflowClient.approval_outcome = "approved"


def test_workflow_pauses_then_resumes_with_stable_keys(monkeypatch, capsys):
    with pytest.raises(VoscusApprovalPendingError):
        workflow.main()
    assert '"approval_id": "shell-approval"' in capsys.readouterr().out

    monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", "shell-approval")
    with pytest.raises(VoscusApprovalPendingError):
        workflow.main()
    assert '"approval_id": "stage-approval"' in capsys.readouterr().out

    monkeypatch.setenv("VOSCUS_STAGE_APPROVAL_ID", "stage-approval")
    assert workflow.main() == 0
    output = capsys.readouterr().out
    assert '"stage": "completed"' in output
    assert '"github_execution_id": "execution-1"' in output
    assert {key for _stage, key in FakeWorkflowClient.calls if key.endswith(":write")} == {
        "production-agent-v1:write"
    }


def test_workflow_never_reads_operator_or_provider_credentials():
    text = Path(workflow.__file__).read_text(encoding="utf-8")
    assert "VOSCUS_OPERATOR" not in text
    assert "VOSCUS_GITHUB_TOKEN" not in text
    assert "VOSCUS_GIT_HTTPS_TOKEN" not in text


def test_completed_workflow_replays_without_resubmitting_operations(capsys):
    FakeWorkflowClient.run_status = RunStatus.SUCCEEDED
    FakeWorkflowClient.session_status = SessionStatus.COMPLETED

    assert workflow.main() == 0

    assert '"stage": "completed_replay"' in capsys.readouterr().out
    assert FakeWorkflowClient.calls == [
        ("session", "production-agent-v1:session"),
        ("run", "production-agent-v1:run"),
    ]


def test_rejected_approval_stops_and_closes_the_lifecycle(monkeypatch, capsys):
    monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", "shell-approval")
    FakeWorkflowClient.approval_outcome = "rejected"

    assert workflow.main() == 3

    output = capsys.readouterr().out
    assert '"stage": "stopped"' in output
    assert '"outcome": "rejected"' in output
    stages = [stage for stage, _key in FakeWorkflowClient.calls]
    assert stages.count("shell") == 1  # governed resume request, not a process spawn
    assert "stage" not in stages
    assert "commit" not in stages
    assert "push" not in stages
    assert "github" not in stages
    assert stages[-2:] == ["run-complete", "session-complete"]


def test_workflow_refuses_non_disposable_repository(monkeypatch):
    monkeypatch.setenv("VOSCUS_WORKFLOW_GITHUB_REPOSITORY", "production-repository")
    with pytest.raises(RuntimeError, match="must be"):
        workflow.main()


def test_workflow_requires_exact_disposable_confirmation(monkeypatch):
    monkeypatch.setenv("VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION", "yes")
    with pytest.raises(RuntimeError, match="explicitly authorize"):
        workflow.main()
