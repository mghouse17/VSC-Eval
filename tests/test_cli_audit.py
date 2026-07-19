"""Tests for the `voscus audit log` CLI command."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus import cli
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.types import FinalDecision, PolicyDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_escalate_decision_result(triggered_rules=("prod-write",)) -> DecisionResult:
    return DecisionResult(
        decision=FinalDecision.ESCALATE,
        triggered_rules=triggered_rules,
        risk_scores=make_risk_score(0.76),
        blast_radius=make_blast_radius(),
        explanation="Requires approval",
        policy_decision=PolicyDecision.ESCALATE,
        risk_threshold_triggered=None,
        policy_version="2026.07.12",
    )


def _run(capsys, argv):
    """Invoke cli.main(argv) directly, returning (exit_code, stdout, stderr)."""
    exit_code = cli.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def _audit_argv(subcommand, *extra, db):
    return ["audit", subcommand, *extra, "--db", str(db)]


class _CloseTrackingConnProxy:
    """Wraps a real sqlite3.Connection to observe whether .close() was
    called — a real Connection is a C-extension immutable type and cannot
    be monkeypatched or subclassed-in-place for this purpose."""

    def __init__(self, real_conn):
        object.__setattr__(self, "_real_conn", real_conn)
        object.__setattr__(self, "closed", False)

    def __getattr__(self, name):
        return getattr(self._real_conn, name)

    def close(self):
        object.__setattr__(self, "closed", True)
        self._real_conn.close()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db_path(tmp_path):
    path = tmp_path / "voscus.db"
    conn = connect_db(str(path))
    initialize_db(conn)
    conn.close()
    return path


@pytest.fixture()
def seed_svc(db_path):
    """A DatabaseService for seeding/inspecting db_path. The CLI opens and
    closes its own separate connection per invocation."""
    conn = connect_db(str(db_path))
    svc = DatabaseService(conn)
    yield svc
    conn.close()


def _seed_decision(svc, *, agent_id="claude-code", action_type="code_write", dr=None):
    """Return (action_id, decision_id) for a persisted action + decision
    (action_recorded + decision_recorded audit events)."""
    action_id = svc.log_action(
        make_action(id=uuid4(), agent_id=agent_id, action_type=action_type)
    )
    decision_id = svc.log_decision(action_id, dr or _make_escalate_decision_result())
    return action_id, decision_id


def _seed_resolved_escalation(svc, *, outcome="approved", reason="Checked, fine", reviewed_by="alice"):
    """Return (escalation_id, decision_id, action_id) for a fully resolved
    approval (action_recorded, decision_recorded, escalation_created,
    escalation_resolved audit events)."""
    action_id, decision_id = _seed_decision(svc)
    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="high")
    svc.resolve_approval(
        approval_id=escalation_id, outcome=outcome, reason=reason, reviewed_by=reviewed_by
    )
    return escalation_id, decision_id, action_id


# ---------------------------------------------------------------------------
# Basic listing (5)
# ---------------------------------------------------------------------------


def test_audit_log_lists_records(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert "decision_recorded" in out


def test_audit_log_empty_result_returns_zero(db_path, capsys):
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert "No audit records found." in out


def test_audit_log_prints_required_columns(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    for col in ("ID", "DECISION", "RULES", "RISK", "TIMESTAMP"):
        assert col in out


def test_audit_log_orders_newest_first(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)  # action_recorded then decision_recorded
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    event_types = [r["event_type"] for r in body]
    assert event_types.index("decision_recorded") < event_types.index("action_recorded")


def test_audit_log_does_not_modify_database(db_path, capsys):
    conn = connect_db(str(db_path))
    svc = DatabaseService(conn)
    _seed_decision(svc)
    conn.close()

    before = db_path.read_bytes()
    code, _, _ = _run(capsys, _audit_argv("log", db=db_path))
    after = db_path.read_bytes()

    assert code == 0
    assert after == before


# ---------------------------------------------------------------------------
# Agent filter (3)
# ---------------------------------------------------------------------------


def test_audit_log_filters_by_action_agent(db_path, seed_svc, capsys):
    _seed_decision(seed_svc, agent_id="claude-code")
    code, out, _ = _run(capsys, _audit_argv("log", "--agent", "claude-code", db=db_path))
    assert code == 0
    assert "claude-code" in out


def test_audit_log_agent_filter_excludes_other_agents(db_path, seed_svc, capsys):
    _seed_decision(seed_svc, agent_id="claude-code")
    code, out, _ = _run(capsys, _audit_argv("log", "--agent", "someone-else", db=db_path))
    assert code == 0
    assert "No audit records found." in out


def test_audit_log_rejects_empty_agent(db_path, capsys):
    code, _, err = _run(capsys, _audit_argv("log", "--agent", "   ", db=db_path))
    assert code == 2
    assert "error:" in err


# ---------------------------------------------------------------------------
# Date filter (5)
# ---------------------------------------------------------------------------


def test_audit_log_filters_by_days(db_path, seed_svc, capsys, monkeypatch):
    conn = seed_svc.connection
    old_audit_id = str(uuid4())
    conn.execute(
        "INSERT INTO audit_log (audit_id, event_type, actor_type, actor_id, created_at)"
        " VALUES (?, 'policy_reloaded', 'admin', 'admin', '2000-01-01 00:00:00')",
        (old_audit_id,),
    )
    conn.commit()
    fixed_now = datetime(2026, 7, 12, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(cli, "_utc_now", lambda: fixed_now)

    code, out, _ = _run(capsys, _audit_argv("log", "--days", "7", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    assert old_audit_id not in [r["id"] for r in body]


def test_audit_log_days_uses_utc_cutoff(db_path, seed_svc, capsys, monkeypatch):
    conn = seed_svc.connection
    recent_audit_id = str(uuid4())
    fixed_now = datetime(2026, 7, 12, 12, 0, 0, tzinfo=timezone.utc)
    cutoff_boundary = (fixed_now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO audit_log (audit_id, event_type, actor_type, actor_id, created_at)"
        " VALUES (?, 'policy_reloaded', 'admin', 'admin', ?)",
        (recent_audit_id, cutoff_boundary),
    )
    conn.commit()
    monkeypatch.setattr(cli, "_utc_now", lambda: fixed_now)

    code, out, _ = _run(capsys, _audit_argv("log", "--days", "7", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    assert recent_audit_id in [r["id"] for r in body]


def test_audit_log_rejects_zero_days(db_path, capsys):
    code, _, err = _run(capsys, _audit_argv("log", "--days", "0", db=db_path))
    assert code == 2
    assert "error:" in err


def test_audit_log_rejects_negative_days(db_path, capsys):
    code, _, err = _run(capsys, _audit_argv("log", "--days", "-1", db=db_path))
    assert code == 2
    assert "error:" in err


def test_audit_log_rejects_excessive_days(db_path, capsys):
    code, _, err = _run(capsys, _audit_argv("log", "--days", "3651", db=db_path))
    assert code == 2
    assert "error:" in err


# ---------------------------------------------------------------------------
# Action-type filter (2)
# ---------------------------------------------------------------------------


def test_audit_log_filters_by_action_type(db_path, seed_svc, capsys):
    _seed_decision(seed_svc, action_type="code_write")
    code, out, _ = _run(capsys, _audit_argv("log", "--action-type", "code_write", db=db_path))
    assert code == 0
    assert "code_write" in out


def test_audit_log_rejects_invalid_action_type(db_path, capsys):
    code, _, err = _run(capsys, _audit_argv("log", "--action-type", "not_a_real_type", db=db_path))
    assert code == 2
    assert "error:" in err


def test_audit_log_rejects_invalid_decision_filter(db_path, capsys):
    """A --decision value outside the canonical vocabulary is a usage error."""
    code, _, err = _run(capsys, _audit_argv("log", "--decision", "BOGUS", db=db_path))
    assert code == 2
    assert "error:" in err


def test_cli_utc_now_returns_timezone_aware_utc():
    """_utc_now (real, un-monkeypatched) must return an aware UTC datetime."""
    now = cli._utc_now()
    assert now.tzinfo is not None
    assert now.utcoffset() == timedelta(0)


# ---------------------------------------------------------------------------
# Combined filters (1)
# ---------------------------------------------------------------------------


def test_audit_log_combines_agent_days_and_action_type_filters(db_path, seed_svc, capsys, monkeypatch):
    _seed_decision(seed_svc, agent_id="claude-code", action_type="code_write")
    fixed_now = datetime(2026, 7, 12, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(cli, "_utc_now", lambda: fixed_now)

    code, out, _ = _run(
        capsys,
        _audit_argv(
            "log", "--agent", "claude-code", "--days", "7", "--action-type", "code_write", db=db_path
        ),
    )
    assert code == 0
    assert "decision_recorded" in out

    code2, out2, _ = _run(
        capsys,
        _audit_argv(
            "log", "--agent", "claude-code", "--days", "7", "--action-type", "config_change", db=db_path
        ),
    )
    assert code2 == 0
    assert "No audit records found." in out2


# ---------------------------------------------------------------------------
# Human review (4)
# ---------------------------------------------------------------------------


def test_audit_log_displays_human_review_outcome(db_path, seed_svc, capsys):
    _seed_resolved_escalation(seed_svc, outcome="approved")
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert "approved" in out


def test_audit_log_hides_review_reason_in_table_mode(db_path, seed_svc, capsys):
    _seed_resolved_escalation(seed_svc, reason="Secret sensitive reason xyz")
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert "Secret sensitive reason xyz" not in out


def test_audit_log_json_includes_review_details(db_path, seed_svc, capsys):
    _seed_resolved_escalation(seed_svc, reason="Checked, fine", reviewed_by="alice")
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    resolved = next(r for r in body if r["event_type"] == "escalation_resolved")
    assert resolved["human_review"]["reason"] == "Checked, fine"
    assert resolved["human_review"]["reviewed_by"] == "alice"


def test_audit_log_preserves_reviewer_identity_source(db_path, seed_svc, capsys):
    _seed_resolved_escalation(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    resolved = next(r for r in body if r["event_type"] == "escalation_resolved")
    assert resolved["human_review"]["reviewer_identity_source"] == "cli_self_asserted"


# ---------------------------------------------------------------------------
# Stored data validation (4)
# ---------------------------------------------------------------------------


def test_audit_log_rejects_malformed_rules_json(db_path, seed_svc, capsys):
    _, decision_id = _seed_decision(seed_svc)
    seed_svc.connection.execute(
        "UPDATE decisions SET triggered_rules_json = ? WHERE decision_id = ?",
        ("{not valid", decision_id),
    )
    seed_svc.connection.commit()
    code, _, err = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 1
    assert "error:" in err


def test_audit_log_rejects_malformed_risk_scores_json(db_path, seed_svc, capsys):
    _, decision_id = _seed_decision(seed_svc)
    seed_svc.connection.execute(
        "UPDATE decisions SET risk_scores_json = ? WHERE decision_id = ?",
        ("{not valid", decision_id),
    )
    seed_svc.connection.commit()
    code, _, err = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 1
    assert "error:" in err


def test_audit_log_rejects_non_finite_risk_score(db_path, seed_svc, capsys):
    _, decision_id = _seed_decision(seed_svc)
    seed_svc.connection.execute(
        "UPDATE decisions SET risk_scores_json = ? WHERE decision_id = ?",
        ('{"overall_risk": NaN}', decision_id),
    )
    seed_svc.connection.commit()
    code, _, err = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 1
    assert "error:" in err


def test_audit_log_rejects_invalid_human_review_json(db_path, seed_svc, capsys):
    # audit_log blocks UPDATE/DELETE (immutability triggers) — inject the
    # malformed value at INSERT time via a raw row instead.
    seed_svc.connection.execute(
        "INSERT INTO audit_log (audit_id, event_type, actor_type, actor_id,"
        " human_review_json, created_at)"
        " VALUES (?, 'human_review_recorded', 'human', 'alice', ?, ?)",
        (str(uuid4()), "{not valid", "2026-01-01 00:00:00"),
    )
    seed_svc.connection.commit()
    code, _, err = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 1
    assert "error:" in err


# ---------------------------------------------------------------------------
# Audit verification (3)
# ---------------------------------------------------------------------------


def test_audit_log_verify_succeeds_for_valid_chain(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", "--verify", db=db_path))
    assert code == 0
    assert "Audit chain: valid" in out


def test_audit_log_verify_fails_for_invalid_chain(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    # Inject a row whose previous_hash can't possibly match the real prior
    # row's entry_hash — audit_log blocks UPDATE, so this must be a raw
    # INSERT, not tampering with an existing row.
    seed_svc.connection.execute(
        "INSERT INTO audit_log (audit_id, event_type, actor_type, actor_id,"
        " previous_hash, entry_hash, created_at)"
        " VALUES (?, 'policy_reloaded', 'admin', 'admin', 'GENESIS', ?, ?)",
        (str(uuid4()), "0" * 64, "2026-01-01 00:00:00"),
    )
    seed_svc.connection.commit()
    code, out, err = _run(capsys, _audit_argv("log", "--verify", db=db_path))
    assert code == 1
    assert "audit chain verification failed" in err
    assert "Audit chain: valid" not in out


def test_audit_log_without_verify_does_not_claim_chain_is_valid(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert "Audit chain: valid" not in out


# ---------------------------------------------------------------------------
# Database safety (4)
# ---------------------------------------------------------------------------


def test_audit_log_missing_database_returns_exit_1(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.db"
    code, _, err = _run(capsys, _audit_argv("log", db=missing))
    assert code == 1
    assert "error:" in err


def test_audit_log_does_not_create_missing_database(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.db"
    code, _, _ = _run(capsys, _audit_argv("log", db=missing))
    assert code == 1
    assert not missing.exists()


def test_audit_log_rejects_incompatible_schema(tmp_path, capsys):
    db_file = tmp_path / "incomplete.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE unrelated (x TEXT)")
    conn.commit()
    conn.close()

    code, _, err = _run(capsys, _audit_argv("log", db=db_file))
    assert code == 1
    assert "error:" in err


def test_audit_log_closes_database_connection(db_path, capsys, monkeypatch):
    real_connect_db = cli.connect_db
    proxy_holder: dict = {}

    def _fake_connect_db(path, *, existing_only=False, read_only=False):
        conn = real_connect_db(path, existing_only=existing_only, read_only=read_only)
        proxy = _CloseTrackingConnProxy(conn)
        proxy_holder["proxy"] = proxy
        return proxy

    monkeypatch.setattr(cli, "connect_db", _fake_connect_db)

    code, _, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert proxy_holder["proxy"].closed is True


# ---------------------------------------------------------------------------
# JSON output (4)
# ---------------------------------------------------------------------------


def test_audit_log_json_is_valid(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    json.loads(out)  # must not raise


def test_audit_log_json_uses_stable_key_set(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    _seed_resolved_escalation(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    expected_keys = {
        "id", "event_type", "timestamp", "agent_id", "action_id", "action_type",
        "decision_id", "escalation_id", "decision", "policy_version", "rules",
        "overall_risk", "human_review",
    }
    for record in body:
        assert set(record.keys()) == expected_keys


def test_audit_log_json_uses_id_not_audit_id(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    assert "id" in body[0]
    assert "audit_id" not in body[0]


def test_audit_log_json_serializes_unknown_risk_as_null(db_path, seed_svc, capsys):
    seed_svc.log_action(make_action(id=uuid4()))  # action_recorded only, no decision
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    action_recorded = next(r for r in body if r["event_type"] == "action_recorded")
    assert action_recorded["overall_risk"] is None


# ---------------------------------------------------------------------------
# Failure redaction (1)
# ---------------------------------------------------------------------------


def test_audit_log_database_failure_does_not_leak_exception(db_path, capsys, monkeypatch):
    marker = "secret-internal-token-xyz"

    def _boom(self, **kwargs):  # noqa: ARG001
        raise RuntimeError(marker)

    monkeypatch.setattr(DatabaseService, "list_audit_entries", _boom)
    code, out, err = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 1
    assert marker not in out
    assert marker not in err


# ---------------------------------------------------------------------------
# Additional hardening (5)
# ---------------------------------------------------------------------------


def test_audit_log_verify_uses_consistent_snapshot(db_path, seed_svc, capsys, monkeypatch):
    # WAL mode is required for the TEST mechanism, not the implementation:
    # in SQLite's default rollback-journal mode, a concurrent writer's
    # commit can block or fail ("database is locked") while the audit
    # connection's read transaction holds even a SHARED lock, which would
    # make this test flaky for reasons unrelated to what it's proving.
    seed_svc.connection.execute("PRAGMA journal_mode=WAL")
    _seed_decision(seed_svc)

    real_verify = DatabaseService.verify_audit_chain

    def _verify_then_concurrent_write(self):
        result = real_verify(self)
        other_conn = connect_db(str(db_path))
        other_svc = DatabaseService(other_conn)
        other_svc.log_action(make_action(id=uuid4(), agent_id="concurrent-writer"))
        other_conn.close()
        return result

    monkeypatch.setattr(DatabaseService, "verify_audit_chain", _verify_then_concurrent_write)

    code, out, _ = _run(capsys, _audit_argv("log", "--verify", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    assert not any(r["agent_id"] == "concurrent-writer" for r in body)


def test_audit_log_verify_json_output_remains_valid_json(db_path, seed_svc, capsys):
    _seed_decision(seed_svc)
    code, out, err = _run(capsys, _audit_argv("log", "--verify", "--json", db=db_path))
    assert code == 0
    json.loads(out)  # must not raise
    assert "Audit chain: valid" in err
    assert "Audit chain: valid" not in out


def test_audit_log_empty_json_output_is_empty_array(db_path, capsys):
    code, out, _ = _run(capsys, _audit_argv("log", "--json", db=db_path))
    assert code == 0
    assert out.strip() == "[]"


def test_audit_log_sanitizes_control_characters_in_table_cells(db_path, seed_svc, capsys):
    _seed_decision(seed_svc, agent_id="claude\x1b[31mHACKED\x1b[0m")
    code, out, _ = _run(capsys, _audit_argv("log", db=db_path))
    assert code == 0
    assert "\x1b" not in out
    assert "\\x1b" in out


def test_audit_log_verify_does_not_claim_joined_context_is_hash_authenticated():
    text = Path("docs/cli.md").read_text(encoding="utf-8")
    normalized = " ".join(text.split())
    assert "not independently authenticated by the audit hash chain" in normalized
