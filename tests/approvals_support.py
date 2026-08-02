"""Shared helpers for the Approval Lifecycle API tests."""

from __future__ import annotations

from pathlib import Path

from voscus.app import create_app
from voscus.config import Config
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.agent_runtime_support import ACTOR, fs_connector

ADMIN_KEY = "admin-secret"


def make_config(db_path: str = ":memory:", ttl: int | None = None):
    """A Config subclass wired for the approvals routes (admin key + optional TTL)."""

    class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
        TESTING = True
        VOSCUS_ADMIN_KEY = ADMIN_KEY
        VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
        VOSCUS_AGENT_KEYS = {"test-key": "agent-1"}
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_DB_PATH = db_path
        VOSCUS_APPROVAL_TTL_SECONDS = ttl

    return _Cfg


def make_app(db_path: str = ":memory:", ttl: int | None = None):
    return create_app(make_config(db_path, ttl))


def headers() -> dict[str, str]:
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


def escalating_delete(workspace: Path, target: str = "doomed"):
    """Build a recursive-delete action that evaluates to ESCALATE (no git needed)."""
    directory = workspace / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "f.txt").write_text("x")
    connector = fs_connector(workspace)
    request = FilesystemActionRequest(
        operation=FilesystemOperation.DELETE, path=target, recursive=True
    )
    action, evaluation = connector.build_and_evaluate(connector.assess(request, ACTOR))
    assert evaluation.decision_result.decision.value == "ESCALATE"
    return action, evaluation


def seed(svc, workspace: Path, *, request_id: str = "req-seed", target: str = "doomed") -> str:
    """Persist one pending ESCALATE approval and return its id (escalation_id)."""
    action, evaluation = escalating_delete(workspace, target)
    _action_id, _decision_id, escalation_id = svc.persist_evaluation(
        action, evaluation, request_id
    )
    assert escalation_id is not None
    return escalation_id
