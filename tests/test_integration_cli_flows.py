"""CLI end-to-end integration tests (Task 4.6).

Escalations are created by the REAL GitHub pipeline (verify -> normalize ->
evaluate -> persist), then read and resolved through the actual argparse CLI
(in-process cli.main, per repo convention). The CLI opens its own connection
per invocation against a file-backed temporary database.
"""

from __future__ import annotations

import json

import pytest

from tests.factories import make_action_dict
from tests.integration_support import (
    AUTH_FILE_PATH,
    INTEGRATION_POLICY_PATH,
    assert_chain_valid,
    make_file_db,
    make_push_payload,
    process_github_event,
    run_cli,
)
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.policy_provider import PolicyProvider

pytestmark = pytest.mark.integration

# The 13 stable keys of `voscus audit log --json` records (see
# tests/test_cli_audit.py::test_audit_log_json_uses_stable_key_set).
_AUDIT_JSON_KEYS = {
    "id",
    "event_type",
    "timestamp",
    "agent_id",
    "action_id",
    "action_type",
    "decision_id",
    "escalation_id",
    "decision",
    "policy_version",
    "rules",
    "overall_risk",
    "human_review",
}


@pytest.fixture(name="policy_set", scope="module")
def _policy_set():
    return PolicyProvider.from_file(INTEGRATION_POLICY_PATH).get()


@pytest.fixture(name="db_path")
def _db_path(tmp_path):
    return make_file_db(tmp_path)


@pytest.fixture(name="svc")
def _svc(db_path):
    conn = connect_db(str(db_path))
    service = DatabaseService(conn)
    yield service
    conn.close()


@pytest.fixture(name="pipeline_escalation")
def _pipeline_escalation(svc, policy_set):
    """A pending escalation created by the real GitHub pipeline (auth-path push)."""
    return process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=(AUTH_FILE_PATH,)),
        delivery_id="int-cli-esc-1",
    )


def test_cli_evaluate_reports_decision_json(tmp_path, capsys):
    """voscus evaluate: preview decision as pure JSON on stdout."""
    action_path = tmp_path / "action.json"
    action_path.write_text(
        json.dumps(
            make_action_dict(
                agent_id="cli-agent",
                action_type="code_write",
                payload={"modified_files": [AUTH_FILE_PATH]},
            )
        ),
        encoding="utf-8",
    )
    code, out, _ = run_cli(
        capsys,
        [
            "evaluate",
            "--action-json",
            str(action_path),
            "--policy",
            INTEGRATION_POLICY_PATH,
            "--json",
        ],
    )
    assert code == 0
    payload = json.loads(out)  # stdout must be valid JSON with no banner
    assert payload["decision"] == "ESCALATE"
    assert "auth_code_requires_review" in payload["triggered_rules"]
    assert payload["facts_source"] == "unverified_input"


def test_cli_approvals_list_shows_pipeline_escalation(
    pipeline_escalation, db_path, capsys
):
    code, out, _ = run_cli(capsys, ["approvals", "list", "--json", "--db", str(db_path)])
    assert code == 0
    records = json.loads(out)
    assert len(records) == 1
    record = records[0]
    assert record["id"] == pipeline_escalation.escalation_id
    assert record["status"] == "pending"
    assert record["decision"] == "ESCALATE"
    assert record["agent_id"] == "octocat"
    assert record["action_type"] == "code_write"
    # Implementation-regression pin: repository push -> team scope -> "medium".
    assert record["urgency"] == "medium"


def test_cli_approve_preserves_escalate_decision_and_audits_reviewer(
    pipeline_escalation, db_path, svc, capsys
):
    code, out, _ = run_cli(
        capsys,
        [
            "approvals",
            "approve",
            pipeline_escalation.escalation_id,
            "--reason",
            "Reviewed the auth change",
            "--reviewed-by",
            "alice",
            "--db",
            str(db_path),
            "--json",
        ],
    )
    assert code == 0
    record = json.loads(out)
    assert record["status"] == "approved"
    assert record["reviewed_by"] == "alice"

    # The original ENGINE decision is immutable — approval state lives apart.
    decision_row = svc.connection.execute(
        "SELECT decision FROM decisions WHERE decision_id = ?",
        (pipeline_escalation.decision_id,),
    ).fetchone()
    assert decision_row["decision"] == "ESCALATE"

    code, out, _ = run_cli(capsys, ["audit", "log", "--json", "--db", str(db_path)])
    assert code == 0
    resolved = [
        r for r in json.loads(out) if r["event_type"] == "escalation_resolved"
    ]
    assert len(resolved) == 1
    review = resolved[0]["human_review"]
    assert review["outcome"] == "approved"
    assert review["reviewed_by"] == "alice"
    # Self-asserted CLI label — NOT an authenticated identity.
    assert review["reviewer_identity_source"] == "cli_self_asserted"
    assert_chain_valid(svc)


def test_cli_audit_log_lists_pipeline_events_with_stable_keys(
    pipeline_escalation, db_path, svc, capsys
):
    svc.resolve_approval(
        approval_id=pipeline_escalation.escalation_id,
        outcome="approved",
        reason="Reviewed",
        reviewed_by="alice",
    )
    code, out, _ = run_cli(capsys, ["audit", "log", "--json", "--db", str(db_path)])
    assert code == 0
    records = json.loads(out)
    event_types = {r["event_type"] for r in records}
    assert {
        "action_recorded",
        "decision_recorded",
        "escalation_created",
        "escalation_resolved",
    } <= event_types
    for record in records:
        assert set(record.keys()) == _AUDIT_JSON_KEYS
    # Canonical vocabulary only.
    assert "REQUIRE_APPROVAL" not in out


def test_cli_audit_verify_passes_on_pipeline_database(
    pipeline_escalation, db_path, capsys
):
    code, out, _ = run_cli(capsys, ["audit", "log", "--verify", "--db", str(db_path)])
    assert code == 0
    assert "Audit chain: valid" in out
