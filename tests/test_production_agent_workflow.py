"""Production workflow orchestration remains resumable across approval pauses."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import production_agent_workflow as workflow
from voscus_sdk import (
    RunStatus, SessionStatus, VoscusApprovalPendingError, VoscusConflictError,
    VoscusConnectionError, VoscusInvalidResponseError, VoscusPolicyNotLoadedError,
    VoscusServiceUnavailableError, VoscusTimeoutError, VoscusTransportError,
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
    # Outage injection: the recorded stage name at which to raise, and what.
    outage_stage: str | None = None
    outage_error: BaseException | None = None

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
        # Raise AFTER recording, so a test can prove the failing call was
        # attempted and that nothing after it was.
        if cls.outage_stage is not None and stage == cls.outage_stage:
            assert cls.outage_error is not None
            raise cls.outage_error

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
    FakeWorkflowClient.outage_stage = None
    FakeWorkflowClient.outage_error = None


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


# ---------------------------------------------------------------------------
# Control-plane outage: fail closed, exit 69, no downstream call
# ---------------------------------------------------------------------------

# (recorded stage, later stages that must NOT be attempted). The full ordered
# pipeline is session -> run -> filesystem -> shell -> stage -> commit -> push
# -> github -> run-complete -> session-complete.
_PIPELINE = [
    "session", "run", "filesystem", "shell", "stage", "commit", "push",
    "github", "run-complete", "session-complete",
]

# A distinctive exception message, so a test can prove no category or event was
# derived from str(exc).
_SENTINEL = "leaky-exception-detail"


def _stages():
    return [stage for stage, _key in FakeWorkflowClient.calls]


def _events(capsys):
    return [
        line for line in capsys.readouterr().out.splitlines() if line.strip()
    ]


@pytest.mark.parametrize(
    "failing_stage",
    ["session", "run", "filesystem", "shell", "stage", "commit", "push",
     "github", "run-complete", "session-complete"],
)
def test_control_plane_outage_exits_69_and_stops_immediately(
    failing_stage, monkeypatch, capsys
):
    """Every remote call, including lifecycle completion, fails closed.

    Session and run creation sit outside the workflow's inner try, and the final
    completions sit after it — so a handler placed anywhere but the outermost
    scope would let those escape as a traceback.
    """
    # Both approvals from `shell` onward: every later stage is only reachable
    # once the two escalating operations have been resolved.
    if _PIPELINE.index(failing_stage) >= _PIPELINE.index("shell"):
        monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", "shell-approval")
        monkeypatch.setenv("VOSCUS_STAGE_APPROVAL_ID", "stage-approval")
    FakeWorkflowClient.outage_stage = failing_stage
    FakeWorkflowClient.outage_error = VoscusConnectionError(_SENTINEL)

    assert workflow.main() == 69

    stages = _stages()
    assert stages[-1] == failing_stage, "the failing call must be the last attempted"
    later = _PIPELINE[_PIPELINE.index(failing_stage) + 1:]
    for stage in later:
        assert stage not in stages, f"{stage} ran after the outage"

    events = _events(capsys)
    outage = [line for line in events if '"control_plane_unavailable"' in line]
    assert len(outage) == 1, events
    payload = json.loads(outage[0])
    assert payload["stage"] == "control_plane_unavailable"
    assert payload["category"] == "connection_error"
    assert payload["operation"]
    assert _SENTINEL not in outage[0], "the exception string leaked into the event"


def test_outage_during_terminal_approval_cleanup_does_not_retry_completion(
    monkeypatch, capsys
):
    """An outage while closing a rejected workflow must not attempt a second close."""
    monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", "shell-approval")
    FakeWorkflowClient.approval_outcome = "rejected"
    FakeWorkflowClient.outage_stage = "run-complete"
    FakeWorkflowClient.outage_error = VoscusServiceUnavailableError(
        "gateway down", status_code=503, code="service_unavailable",
    )

    assert workflow.main() == 69

    stages = _stages()
    assert stages.count("run-complete") == 1
    assert "session-complete" not in stages
    payload = json.loads(
        next(line for line in _events(capsys) if '"control_plane_unavailable"' in line)
    )
    assert payload["operation"] == "run-cancel"
    assert payload["category"] == "service_unavailable"


@pytest.mark.parametrize(
    "error,expected",
    [
        (VoscusTimeoutError(_SENTINEL), "timeout"),
        (VoscusConnectionError(_SENTINEL), "connection_error"),
        (VoscusTransportError(_SENTINEL), "transport_error"),
        (VoscusInvalidResponseError(_SENTINEL), "invalid_response"),
        (
            VoscusPolicyNotLoadedError(
                _SENTINEL, status_code=503, code="policy_not_loaded"
            ),
            "policy_not_loaded",
        ),
        (
            VoscusServiceUnavailableError(_SENTINEL, status_code=502),
            "service_unavailable",
        ),
    ],
)
def test_every_outage_error_resolves_to_a_stable_category(error, expected):
    """Including the BASE transport error, which a type-keyed dict would miss."""
    assert isinstance(error, workflow._OUTAGE_ERRORS)  # pylint: disable=protected-access
    category = workflow.outage_category(error)
    assert category == expected
    # Snake_case, never a class name: every exception class here is CamelCase,
    # so an accidental type(exc).__name__ fallback could not survive this.
    assert category == category.lower()
    assert category != type(error).__name__.lower()
    # And never derived from the exception message.
    assert _SENTINEL not in category
