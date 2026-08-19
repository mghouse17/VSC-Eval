"""Resumable contained-agent production workflow using only the public SDK.

The runner is intentionally credential-blind: it receives one agent broker key,
never an operator, Git transport, or provider credential. Stable idempotency keys
make reruns after approval or container restart continue the same workflow.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from voscus_sdk import (
    CreatePullRequest, FilesystemRead, FilesystemWrite, GitCommit,
    GitPush, GitStage, RunStatus, SessionStatus, ShellRun,
    VoscusApprovalCancelledError, VoscusApprovalExpiredError,
    VoscusApprovalPendingError, VoscusApprovalRejectedError, VoscusClient,
    VoscusConflictError, VoscusConnectionError, VoscusInvalidResponseError,
    VoscusPolicyNotLoadedError, VoscusServiceUnavailableError, VoscusTimeoutError,
    VoscusTransportError,
)

DISPOSABLE_REPOSITORY = "voscus-production-agent-workflow-demo"
DISPOSABLE_BRANCH = "codex/production-agent-workflow"
DISPOSABLE_CONFIRMATION = "RUN DISPOSABLE GITHUB WORKFLOW"
WORKFLOW_PATH = "workflow_change.py"

# EX_UNAVAILABLE (sysexits.h). Distinct from 2 (invariant failure), 3 (terminal
# approval) and 75 (approval pending) so an operator can tell "Voscus could not
# answer" from "Voscus answered no".
EXIT_CONTROL_PLANE_UNAVAILABLE = 69

# No authoritative response was obtained. Every one of these fails the workflow
# closed: none of them may be read as ALLOW, WARN, approval, or success.
#
# VoscusPolicyNotLoadedError is included deliberately. It is NOT a
# VoscusServiceUnavailableError (map_error routes 503 + policy_not_loaded to its
# own class), so omitting it would leave a control-plane failure escaping as an
# untyped traceback. Its distinct category keeps it separable downstream.
_OUTAGE_ERRORS = (
    VoscusTransportError,
    VoscusServiceUnavailableError,
    VoscusPolicyNotLoadedError,
    VoscusInvalidResponseError,
)

# Ordered, matched with isinstance, most-specific-first, and terminated by the
# BASE transport error. A dict keyed by exact type would leave a direct
# VoscusTransportError — or any transport subclass added later — with no
# category, and the fallback must never be a class name: reason codes are a
# published vocabulary, and an exception rename must not silently change one.
_OUTAGE_CATEGORIES: tuple[tuple[type[BaseException], str], ...] = (
    (VoscusTimeoutError, "timeout"),
    (VoscusConnectionError, "connection_error"),
    (VoscusPolicyNotLoadedError, "policy_not_loaded"),
    (VoscusInvalidResponseError, "invalid_response"),
    (VoscusServiceUnavailableError, "service_unavailable"),
    (VoscusTransportError, "transport_error"),
)


def outage_category(exc: BaseException) -> str:
    """The stable category for an outage failure. Never a class name."""
    for error_type, category in _OUTAGE_CATEGORIES:
        if isinstance(exc, error_type):
            return category
    return "control_plane_unavailable"


class _Stage:
    """The remote call currently in flight.

    Every SDK call is preceded by an assignment, so the outermost outage handler
    can name the exact stage without re-deriving it from a traceback.
    """

    __slots__ = ("name",)

    def __init__(self) -> None:
        self.name = "startup"


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _checkpoint(stage: str, **fields: object) -> None:
    print(json.dumps({"workflow": "production-agent-v1", "stage": stage, **fields},
                     sort_keys=True), flush=True)


def _approval_id(name: str) -> str | None:
    return os.environ.get(name, "").strip() or None


def _require_disposable_target(
    owner: str, repository: str, branch: str, base_branch: str, path: str,
) -> None:
    """Keep the credentialed workflow structurally pinned to its demo repository."""
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", owner):
        raise RuntimeError("VOSCUS_WORKFLOW_GITHUB_OWNER is malformed")
    if repository != DISPOSABLE_REPOSITORY:
        raise RuntimeError(
            f"VOSCUS_WORKFLOW_GITHUB_REPOSITORY must be {DISPOSABLE_REPOSITORY!r}"
        )
    if branch != DISPOSABLE_BRANCH or base_branch != "main":
        raise RuntimeError("workflow branch/base are not the disposable topology")
    if path != WORKFLOW_PATH:
        raise RuntimeError("workflow path is not the disposable payload path")
    if os.environ.get("VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION") != DISPOSABLE_CONFIRMATION:
        raise RuntimeError(
            "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION does not explicitly authorize "
            "the disposable workflow"
        )


_TERMINAL_APPROVAL_ERRORS = (
    VoscusApprovalRejectedError,
    VoscusApprovalExpiredError,
    VoscusApprovalCancelledError,
)


def _execute_or_pause(stage: str, approval_id: str | None, call):
    try:
        return call()
    except VoscusApprovalPendingError as exc:
        _checkpoint("approval_pending", operation=stage, approval_id=exc.approval_id)
        raise
    except VoscusConflictError as exc:
        error_type = {
            "execution_rejected": VoscusApprovalRejectedError,
            "approval_expired": VoscusApprovalExpiredError,
            "execution_cancelled": VoscusApprovalCancelledError,
        }.get(exc.code)
        if error_type is None:
            raise
        raise error_type(
            f"approval terminal outcome: {exc.code}", approval_id=approval_id,
        ) from exc


def main() -> int:
    """Run the workflow, failing closed on any control-plane outage.

    The handler is OUTERMOST on purpose. Session and run creation happen before
    the workflow's inner try, and the terminal-approval recovery path itself
    calls complete_run/complete_session — so an outage during cleanup would
    otherwise escape as a traceback or provoke a second completion attempt.
    """
    stage = _Stage()
    try:
        return _run_workflow(stage)
    except _OUTAGE_ERRORS as exc:
        # Exactly one event, carrying only the stage and a closed-vocabulary
        # category. No str(exc), no request body, no response, no credential.
        _checkpoint(
            "control_plane_unavailable",
            operation=stage.name,
            category=outage_category(exc),
        )
        return EXIT_CONTROL_PLANE_UNAVAILABLE


def _run_workflow(stage: _Stage) -> int:  # pylint: disable=too-many-locals,too-many-statements
    base_url = _required("VOSCUS_API_URL")
    project = _required("VOSCUS_PROJECT_ID")
    key_file = Path(_required("VOSCUS_AGENT_API_KEY_FILE"))
    owner = _required("VOSCUS_WORKFLOW_GITHUB_OWNER")
    repository = _required("VOSCUS_WORKFLOW_GITHUB_REPOSITORY")
    branch = _required("VOSCUS_WORKFLOW_BRANCH")
    base_branch = os.environ.get("VOSCUS_WORKFLOW_BASE_BRANCH", "main").strip()
    prefix = os.environ.get("VOSCUS_WORKFLOW_KEY_PREFIX", "production-agent-v1").strip()
    path = os.environ.get("VOSCUS_WORKFLOW_PATH", WORKFLOW_PATH).strip()
    python_executable = os.environ.get(
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE", "/usr/local/bin/python3.12"
    ).strip()
    _require_disposable_target(owner, repository, branch, base_branch, path)
    agent_key = key_file.read_text(encoding="utf-8").strip()
    content = b'"""Change produced by the contained production workflow."""\nprint("ok")\n'

    with VoscusClient(api_key=agent_key, base_url=base_url,
                      default_project_id=project, max_retries=1) as client:
        stage.name = "session-create"
        session = client.start_session(
            agent_name="production-agent", metadata={"workflow": "production-agent-v1"},
            idempotency_key=f"{prefix}:session",
        )
        stage.name = "run-create"
        run = client.start_run(
            session=session, objective="edit, verify, stage, commit, push, and open PR",
            metadata={"workflow": "production-agent-v1"},
            idempotency_key=f"{prefix}:run",
        )
        if run.status is RunStatus.SUCCEEDED:
            if session.status is SessionStatus.ACTIVE:
                stage.name = "session-complete"
                session = client.complete_session(
                    session, status=SessionStatus.COMPLETED,
                    idempotency_key=f"{prefix}:session-complete",
                )
            if session.status is not SessionStatus.COMPLETED:
                raise RuntimeError("succeeded workflow run has an invalid session status")
            _checkpoint(
                "completed_replay", session_id=session.session_id, run_id=run.run_id,
            )
            return 0
        if run.status is not RunStatus.RUNNING or session.status is not SessionStatus.ACTIVE:
            raise RuntimeError("workflow lifecycle cannot be resumed safely")
        run_meta = getattr(run, "meta", None)
        resumed_run = run_meta is not None and run_meta.status_code == 200
        linkage = {"session_id": session.session_id, "run_id": run.run_id}
        try:
            stage.name = "filesystem-write"
            written = client.filesystem.execute(
                FilesystemWrite(path=path, content=content, create_parents=True),
                idempotency_key=f"{prefix}:write", **linkage,
            )
            stage.name = "filesystem-replay"
            replay = client.filesystem.execute(
                FilesystemWrite(path=path, content=content, create_parents=True),
                idempotency_key=f"{prefix}:write", **linkage,
            )
            if replay.operation_id != written.operation_id:
                raise RuntimeError("filesystem replay did not return the original operation")
            if not resumed_run:
                stage.name = "filesystem-read"
                read = client.filesystem.execute(
                    FilesystemRead(path=path), idempotency_key=f"{prefix}:read",
                    **linkage,
                )
                if read.content != content:
                    raise RuntimeError("guarded read did not confirm the exact written bytes")

            shell_approval = _approval_id("VOSCUS_SHELL_APPROVAL_ID")
            stage.name = "shell"
            shell = _execute_or_pause("shell", shell_approval, lambda: (
                client.shell.execute(
                    ShellRun(
                        executable=python_executable, arguments=(path,),
                        declared_paths=(path,), approval_id=shell_approval,
                    ), idempotency_key=f"{prefix}:shell", **linkage,
                )
            ))
            if shell.public_outcome != "succeeded":
                raise RuntimeError("guarded verification command failed")

            stage_approval = _approval_id("VOSCUS_STAGE_APPROVAL_ID")
            stage.name = "stage"
            staged = _execute_or_pause("stage", stage_approval, lambda: (
                client.git.execute(
                    GitStage(paths=(path,), approval_id=stage_approval),
                    idempotency_key=f"{prefix}:stage", **linkage,
                )
            ))
            stage.name = "commit"
            committed = client.git.execute(
                GitCommit(message="Add contained production workflow change"),
                idempotency_key=f"{prefix}:commit", **linkage,
            )
            stage.name = "push"
            pushed = client.git.execute(
                GitPush(remote="origin", source_ref=branch,
                        destination_ref=f"refs/heads/{branch}", set_upstream=True),
                idempotency_key=f"{prefix}:push", **linkage,
            )
            stage.name = "github"
            pull_request = client.github.execute(
                CreatePullRequest(
                    owner=owner, repository=repository,
                    title="Contained production agent workflow", head=branch,
                    base=base_branch,
                    body="Created through authenticated guarded Voscus operations.",
                    expected_head_sha=pushed.head_after,
                ), idempotency_key=f"{prefix}:pull-request", **linkage,
            )
            if pull_request.execution_status != "succeeded":
                raise RuntimeError("GitHub operation requires authenticated recovery")
        except _TERMINAL_APPROVAL_ERRORS as exc:
            stage.name = "run-cancel"
            completed_run = client.complete_run(
                run, status=RunStatus.CANCELLED,
                summary="workflow stopped by terminal approval",
                idempotency_key=f"{prefix}:run-cancel",
            )
            stage.name = "session-complete"
            completed_session = client.complete_session(
                session, status=SessionStatus.COMPLETED,
                idempotency_key=f"{prefix}:session-complete",
            )
            outcome = type(exc).__name__.removeprefix("VoscusApproval").removesuffix(
                "Error"
            ).lower()
            _checkpoint(
                "stopped", outcome=outcome, approval_id=exc.approval_id,
                session_id=completed_session.session_id, run_id=completed_run.run_id,
            )
            return 3
        stage.name = "run-complete"
        completed_run = client.complete_run(
            run, status=RunStatus.SUCCEEDED,
            summary="guarded edit/test/stage/commit/push/PR completed",
            idempotency_key=f"{prefix}:run-complete",
        )
        stage.name = "session-complete"
        completed_session = client.complete_session(
            session, status=SessionStatus.COMPLETED,
            idempotency_key=f"{prefix}:session-complete",
        )
        _checkpoint(
            "completed", session_id=completed_session.session_id,
            run_id=completed_run.run_id, filesystem_operation_id=written.operation_id,
            shell_operation_id=shell.operation_id, stage_operation_id=staged.operation_id,
            commit_operation_id=committed.operation_id,
            push_operation_id=pushed.operation_id,
            github_action_id=pull_request.action_id,
            github_decision_id=pull_request.decision_id,
            github_execution_id=pull_request.execution_id,
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VoscusApprovalPendingError as exc:
        raise SystemExit(75) from exc
    except RuntimeError as exc:
        print(json.dumps({"workflow": "production-agent-v1", "stage": "failed",
                          "error": str(exc)}, sort_keys=True), file=sys.stderr)
        raise SystemExit(2) from exc
