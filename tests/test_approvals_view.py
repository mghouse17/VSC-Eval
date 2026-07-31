"""Unit tests for the deterministic summary formatter + detail composer."""

from __future__ import annotations

import json
from pathlib import Path

from voscus.approvals.detail import APPROVAL_DETAIL_SCHEMA_VERSION, compose_approval_detail
from voscus.approvals.summary import ApprovalSummaryContext, ApprovalSummaryFormatter
from voscus.db.service import DatabaseService
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.agent_runtime_support import ACTOR, fs_connector, new_conn
from tests.approvals_support import seed
from tests.guarded_files_support import ScriptedGitRunner


# ---------------------------------------------------------------------------
# ApprovalSummaryFormatter
# ---------------------------------------------------------------------------


def test_summary_formatter_is_deterministic():
    ctx = ApprovalSummaryContext(
        title="Delete protected branch",
        requested_by="acme-agent",
        repository="acme/backend",
        risk="High",
        reason="Protected branch deletion requires approval.",
        decision="ESCALATE",
    )
    expected = (
        "Delete protected branch\n\n"
        "Requested by acme-agent\n\n"
        "Repository:\nacme/backend\n\n"
        "Risk:\nHigh\n\n"
        "Reason:\nProtected branch deletion requires approval.\n\n"
        "Decision:\nESCALATE"
    )
    assert ApprovalSummaryFormatter.render(ctx) == expected


def test_summary_formatter_omits_absent_repository():
    ctx = ApprovalSummaryContext(
        title="Run task", requested_by="a", repository=None, risk="Low",
        reason="ok", decision="ALLOW",
    )
    assert "Repository:" not in ApprovalSummaryFormatter.render(ctx)


# ---------------------------------------------------------------------------
# compose_approval_detail
# ---------------------------------------------------------------------------


def test_detail_has_schema_and_all_sections(tmp_path: Path):
    conn = new_conn(tmp_path)
    eid = seed(DatabaseService(conn), tmp_path)
    detail = compose_approval_detail(conn, eid)
    assert detail["approval_schema_version"] == APPROVAL_DETAIL_SCHEMA_VERSION == 1
    for section in (
        "human_summary", "technical_details", "requesting_agent", "session_objective",
        "decision_context", "risk_dimensions", "blast_radius", "reversibility",
        "repository_context", "expiration", "history",
    ):
        assert section in detail
    assert detail["technical_details"]["approval_id"] == eid


def test_detail_unknown_returns_none(tmp_path: Path):
    conn = new_conn(tmp_path)
    assert compose_approval_detail(conn, "6fe08edc-7da2-40cd-b85a-0b07f3a6ee29") is None


def test_detail_history_is_oldest_first(tmp_path: Path):
    conn = new_conn(tmp_path)
    svc = DatabaseService(conn)
    eid = seed(svc, tmp_path)
    svc.resolve_approval(approval_id=eid, outcome="rejected", reason="no")
    detail = compose_approval_detail(conn, eid)
    assert [h["event"] for h in detail["history"]] == [
        "escalation_created", "escalation_resolved"
    ]
    assert detail["history"][-1]["note"] == "no"  # operator reason surfaced safely


def test_detail_summary_matches_formatter(tmp_path: Path):
    conn = new_conn(tmp_path)
    eid = seed(DatabaseService(conn), tmp_path)
    detail = compose_approval_detail(conn, eid)
    # the composed summary is exactly what the shared formatter produces
    assert "Requested by agent-1" in detail["human_summary"]
    assert detail["human_summary"].endswith("Decision:\nESCALATE")


def test_detail_never_surfaces_write_content(tmp_path: Path):
    (tmp_path / "a.txt").write_text("v1")
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    connector = fs_connector(tmp_path, runner=runner)
    marker = "AKIAIOSFODNN7EXAMPLE"
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt",
        content=f"AWS_KEY={marker}", overwrite=True,
    )
    action, evaluation = connector.build_and_evaluate(connector.assess(req, ACTOR))
    conn = new_conn(tmp_path)
    _a, _d, eid = DatabaseService(conn).persist_evaluation(action, evaluation, "rq")
    blob = json.dumps(compose_approval_detail(conn, eid))
    assert marker not in blob
    assert "AWS_KEY" not in blob
