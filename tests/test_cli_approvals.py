"""Tests for the `voscus approvals` CLI commands."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus import cli
from voscus.db.service import DatabaseService
from voscus.db.store import DatabaseError, connect_db, initialize_db
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.types import FinalDecision, PolicyDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_escalate_decision_result() -> DecisionResult:
    return DecisionResult(
        decision=FinalDecision.ESCALATE,
        triggered_rules=("test-rule",),
        risk_scores=make_risk_score(0.4),
        blast_radius=make_blast_radius(),
        explanation="Requires approval",
        policy_decision=PolicyDecision.ESCALATE,
        risk_threshold_triggered=None,
        policy_version="2026.06.09",
    )


def _run(capsys, argv):
    """Invoke cli.main(argv) directly, returning (exit_code, stdout, stderr)."""
    exit_code = cli.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def _approvals_argv(subcommand, *extra, db):
    return ["approvals", subcommand, *extra, "--db", str(db)]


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


def _seed_pending_approval(svc) -> tuple[str, str, str]:
    """Return (escalation_id, decision_id, action_id) for a pending
    approval linked to an ESCALATE decision."""
    action_id = svc.log_action(make_action(id=uuid4()))
    decision_id = svc.log_decision(action_id, _make_escalate_decision_result())
    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="high")
    return escalation_id, decision_id, action_id


# ---------------------------------------------------------------------------
# Listing (5)
# ---------------------------------------------------------------------------


def test_approvals_list_shows_pending_records(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 0
    assert escalation_id in out


def test_approvals_list_excludes_approved_and_rejected_records(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    seed_svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    code, out, _ = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 0
    assert escalation_id not in out


def test_approvals_list_orders_records_deterministically(db_path, seed_svc, capsys):
    # created_at has second resolution — two escalations seeded microseconds
    # apart can tie, in which case escalation_id ASC (a random UUID) breaks
    # the tie. So this checks the output matches its own claimed sort key,
    # not that the two records appear in creation-call order.
    _seed_pending_approval(seed_svc)
    _seed_pending_approval(seed_svc)
    code, out, _ = _run(capsys, _approvals_argv("list", "--json", db=db_path))
    assert code == 0
    records = json.loads(out)
    assert len(records) == 2
    keys = [(r["created_at"], r["id"]) for r in records]
    assert keys == sorted(keys)


def test_approvals_list_empty_queue_returns_zero(db_path, capsys):
    code, out, _ = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 0
    assert "No pending approvals." in out


def test_approvals_list_prints_required_columns(db_path, seed_svc, capsys):
    _seed_pending_approval(seed_svc)
    code, out, _ = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 0
    assert "ID" in out
    assert "ROLE" in out
    assert "URGENCY" in out


# ---------------------------------------------------------------------------
# Approval (4)
# ---------------------------------------------------------------------------


def test_approvals_approve_marks_pending_record_approved(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, _, _ = _run(
        capsys, _approvals_argv("approve", escalation_id, "--reason", "Looks good", db=db_path)
    )
    assert code == 0
    row = seed_svc.connection.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["status"] == "approved"


def test_approvals_approve_records_reason(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    _run(capsys, _approvals_argv("approve", escalation_id, "--reason", "Checked, fine", db=db_path))
    row = seed_svc.connection.execute(
        "SELECT human_review_json FROM audit_log"
        " WHERE escalation_id = ? AND event_type = 'escalation_resolved'",
        (escalation_id,),
    ).fetchone()
    assert json.loads(row["human_review_json"])["feedback"] == "Checked, fine"


def test_approvals_approve_records_resolution_timestamp(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    _run(capsys, _approvals_argv("approve", escalation_id, "--reason", "ok", db=db_path))
    row = seed_svc.connection.execute(
        "SELECT resolved_at FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["resolved_at"] is not None


def test_approvals_approve_returns_confirmation(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(capsys, _approvals_argv("approve", escalation_id, "--reason", "ok", db=db_path))
    assert code == 0
    assert escalation_id in out
    assert "approved" in out


# ---------------------------------------------------------------------------
# Rejection (3)
# ---------------------------------------------------------------------------


def test_approvals_reject_marks_pending_record_rejected(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, _, _ = _run(
        capsys, _approvals_argv("reject", escalation_id, "--reason", "Too risky", db=db_path)
    )
    assert code == 0
    row = seed_svc.connection.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["status"] == "rejected"


def test_approvals_reject_records_reason(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    _run(capsys, _approvals_argv("reject", escalation_id, "--reason", "Unsafe change", db=db_path))
    row = seed_svc.connection.execute(
        "SELECT human_review_json FROM audit_log"
        " WHERE escalation_id = ? AND event_type = 'escalation_resolved'",
        (escalation_id,),
    ).fetchone()
    assert json.loads(row["human_review_json"])["feedback"] == "Unsafe change"


def test_approvals_reject_returns_confirmation(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(capsys, _approvals_argv("reject", escalation_id, "--reason", "ok", db=db_path))
    assert code == 0
    assert escalation_id in out
    assert "rejected" in out


# ---------------------------------------------------------------------------
# Validation and state (7)
# ---------------------------------------------------------------------------


def test_approvals_approve_missing_id_returns_exit_2():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["approvals", "approve", "--reason", "ok"])
    assert exc_info.value.code == 2


def test_approvals_reject_missing_id_returns_exit_2():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["approvals", "reject", "--reason", "ok"])
    assert exc_info.value.code == 2


def test_approvals_reason_is_required(db_path, seed_svc):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["approvals", "approve", escalation_id, "--db", str(db_path)])
    assert exc_info.value.code == 2


def test_approvals_whitespace_reason_is_rejected(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, _, err = _run(capsys, _approvals_argv("approve", escalation_id, "--reason", "   ", db=db_path))
    assert code == 2
    assert "error:" in err


def test_approvals_cannot_resolve_already_approved_record(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    seed_svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="first")
    code, _, err = _run(
        capsys, _approvals_argv("approve", escalation_id, "--reason", "second", db=db_path)
    )
    assert code == 2
    assert "already resolved" in err


def test_approvals_cannot_resolve_already_rejected_record(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    seed_svc.resolve_approval(approval_id=escalation_id, outcome="rejected", reason="first")
    code, _, err = _run(
        capsys, _approvals_argv("reject", escalation_id, "--reason", "second", db=db_path)
    )
    assert code == 2
    assert "already resolved" in err


def test_approvals_unknown_id_returns_exit_2(db_path, capsys):
    code, _, err = _run(capsys, _approvals_argv("approve", str(uuid4()), "--reason", "ok", db=db_path))
    assert code == 2
    assert "not found" in err


# ---------------------------------------------------------------------------
# Approval ID canonicalization (2)
# ---------------------------------------------------------------------------


def test_approvals_rejects_malformed_approval_id(db_path, capsys):
    code, _, err = _run(capsys, _approvals_argv("approve", "not-a-uuid", "--reason", "ok", db=db_path))
    assert code == 2
    assert "error:" in err


def test_approval_confirmation_uses_canonical_id(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(
        capsys, _approvals_argv("approve", escalation_id.upper(), "--reason", "ok", db=db_path)
    )
    assert code == 0
    assert escalation_id in out
    assert escalation_id.upper() not in out


# ---------------------------------------------------------------------------
# Audit and trust integrity (5)
# ---------------------------------------------------------------------------


def test_approval_does_not_modify_original_engine_decision(db_path, seed_svc, capsys):
    escalation_id, decision_id, _ = _seed_pending_approval(seed_svc)
    _run(capsys, _approvals_argv("approve", escalation_id, "--reason", "ok", db=db_path))
    row = seed_svc.connection.execute(
        "SELECT decision FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    assert row["decision"] == "ESCALATE"


def test_approval_does_not_modify_risk_scores_or_policy_version(db_path, seed_svc, capsys):
    escalation_id, decision_id, _ = _seed_pending_approval(seed_svc)
    before = seed_svc.connection.execute(
        "SELECT risk_scores_json, policy_version FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    _run(capsys, _approvals_argv("reject", escalation_id, "--reason", "unsafe", db=db_path))
    after = seed_svc.connection.execute(
        "SELECT risk_scores_json, policy_version FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    assert after["risk_scores_json"] == before["risk_scores_json"]
    assert after["policy_version"] == before["policy_version"]


def test_resolution_appends_or_preserves_audit_history(db_path, seed_svc, capsys):
    escalation_id, _, action_id = _seed_pending_approval(seed_svc)
    before = seed_svc.connection.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id = ?", (action_id,)
    ).fetchone()[0]
    _run(capsys, _approvals_argv("approve", escalation_id, "--reason", "ok", db=db_path))
    after = seed_svc.connection.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id = ?", (action_id,)
    ).fetchone()[0]
    assert after > before


def test_cli_reviewed_by_is_documented_as_self_asserted():
    text = Path("docs/cli.md").read_text(encoding="utf-8")
    normalized = " ".join(text.split())
    assert (
        "`--reviewed-by` is a self-asserted audit label. The approvals CLI "
        "does not authenticate the reviewer's identity."
    ) in normalized


def test_resolution_does_not_claim_authenticated_reviewer_identity(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, err = _run(
        capsys,
        _approvals_argv(
            "approve", escalation_id, "--reason", "ok", "--reviewed-by", "alice", db=db_path
        ),
    )
    assert code == 0
    combined = (out + err).lower()
    assert "verified" not in combined
    assert "authenticated" not in combined


# ---------------------------------------------------------------------------
# JSON mode — one genuinely stable shape (8)
# ---------------------------------------------------------------------------


def test_approvals_list_json_uses_id_field(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(capsys, _approvals_argv("list", "--json", db=db_path))
    assert code == 0
    body = json.loads(out)
    assert body[0]["id"] == escalation_id
    assert "escalation_id" not in body[0]


def test_approvals_approve_json_is_valid(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(
        capsys, _approvals_argv("approve", escalation_id, "--reason", "ok", "--json", db=db_path)
    )
    assert code == 0
    body = json.loads(out)
    assert body["id"] == escalation_id
    assert body["status"] == "approved"


def test_approvals_reject_json_is_valid(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    code, out, _ = _run(
        capsys, _approvals_argv("reject", escalation_id, "--reason", "ok", "--json", db=db_path)
    )
    assert code == 0
    body = json.loads(out)
    assert body["id"] == escalation_id
    assert body["status"] == "rejected"


def test_approvals_approve_json_contains_recorded_reason(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    _, out, _ = _run(
        capsys,
        _approvals_argv("approve", escalation_id, "--reason", "Solid change", "--json", db=db_path),
    )
    assert json.loads(out)["reason"] == "Solid change"


def test_approvals_reject_json_contains_recorded_reason(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    _, out, _ = _run(
        capsys,
        _approvals_argv("reject", escalation_id, "--reason", "Too broad", "--json", db=db_path),
    )
    assert json.loads(out)["reason"] == "Too broad"


def test_approval_json_commands_use_same_key_set(db_path, seed_svc, capsys):
    id1, _, _ = _seed_pending_approval(seed_svc)
    id2, _, _ = _seed_pending_approval(seed_svc)
    _, list_out, _ = _run(capsys, _approvals_argv("list", "--json", db=db_path))
    _, approve_out, _ = _run(
        capsys, _approvals_argv("approve", id1, "--reason", "ok", "--json", db=db_path)
    )
    _, reject_out, _ = _run(
        capsys, _approvals_argv("reject", id2, "--reason", "ok", "--json", db=db_path)
    )
    list_keys = set(json.loads(list_out)[0].keys())
    approve_keys = set(json.loads(approve_out).keys())
    reject_keys = set(json.loads(reject_out).keys())
    assert list_keys == approve_keys == reject_keys


def test_approvals_list_json_has_null_review_fields(db_path, seed_svc, capsys):
    _seed_pending_approval(seed_svc)
    _, out, _ = _run(capsys, _approvals_argv("list", "--json", db=db_path))
    record = json.loads(out)[0]
    assert record["reason"] is None
    assert record["reviewed_by"] is None
    assert record["review_outcome"] is None


def test_approvals_resolve_json_preserves_overall_risk(db_path, seed_svc, capsys):
    escalation_id, _, _ = _seed_pending_approval(seed_svc)
    _, out, _ = _run(
        capsys, _approvals_argv("approve", escalation_id, "--reason", "ok", "--json", db=db_path)
    )
    assert isinstance(json.loads(out)["overall_risk"], float)


# ---------------------------------------------------------------------------
# Database safety (8)
# ---------------------------------------------------------------------------


def test_approvals_missing_database_returns_exit_1(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.db"
    code, _, err = _run(capsys, _approvals_argv("list", db=missing))
    assert code == 1
    assert "error:" in err


def test_approvals_list_does_not_create_missing_database(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.db"
    code, _, _ = _run(capsys, _approvals_argv("list", db=missing))
    assert code == 1
    assert not missing.exists()


def test_approvals_database_removed_before_open_is_not_recreated(tmp_path, capsys):
    db_file = tmp_path / "voscus.db"
    conn = connect_db(str(db_file))
    initialize_db(conn)
    conn.close()
    db_file.unlink()

    code, _, _ = _run(capsys, _approvals_argv("list", db=db_file))
    assert code == 1
    assert not db_file.exists()


def test_approvals_uninitialized_database_connection_is_closed(db_path, capsys, monkeypatch):
    real_connect_db = cli.connect_db
    proxy_holder: dict = {}

    def _fake_connect_db(path, *, existing_only=False, read_only=False):
        conn = real_connect_db(path, existing_only=existing_only, read_only=read_only)
        proxy = _CloseTrackingConnProxy(conn)
        proxy_holder["proxy"] = proxy
        return proxy

    monkeypatch.setattr(cli, "connect_db", _fake_connect_db)
    monkeypatch.setattr(cli, "is_schema_current", lambda conn: False)

    code, _, _ = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 1
    assert proxy_holder["proxy"].closed is True


def test_approvals_list_opens_read_only_connection(db_path, seed_svc, capsys, monkeypatch):
    """`approvals list` performs no writes and must open a genuinely
    read-only (SQLite mode=ro) connection, like `audit log` — making it
    safe to run alongside the single writable API process."""
    _seed_pending_approval(seed_svc)
    real_connect_db = cli.connect_db
    captured: dict = {}

    def _fake_connect_db(path, *, existing_only=False, read_only=False):
        captured["existing_only"] = existing_only
        captured["read_only"] = read_only
        return real_connect_db(path, existing_only=existing_only, read_only=read_only)

    monkeypatch.setattr(cli, "connect_db", _fake_connect_db)

    code, out, _ = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 0
    assert "pending" in out or "ID" in out  # listing still succeeds on mode=ro
    assert captured["existing_only"] is True
    assert captured["read_only"] is True


def test_approvals_rejects_incomplete_voscus_schema(tmp_path, capsys):
    db_file = tmp_path / "incomplete.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE unrelated (x TEXT)")
    conn.commit()
    conn.close()

    code, _, err = _run(capsys, _approvals_argv("list", db=db_file))
    assert code == 1
    assert "error:" in err


def test_approvals_rejects_database_missing_latest_migration(tmp_path, capsys):
    db_file = tmp_path / "voscus.db"
    conn = connect_db(str(db_file))
    initialize_db(conn)
    conn.execute("DELETE FROM schema_migrations WHERE version = '005_audit_hash_chain'")
    conn.commit()
    conn.close()

    code, _, _ = _run(capsys, _approvals_argv("list", db=db_file))
    assert code == 1


def test_approvals_rejects_recorded_migration_with_missing_table(tmp_path, capsys):
    db_file = tmp_path / "voscus.db"
    conn = connect_db(str(db_file))
    initialize_db(conn)
    conn.execute("DROP TABLE escalations")
    conn.commit()
    conn.close()

    code, _, _ = _run(capsys, _approvals_argv("list", db=db_file))
    assert code == 1


def test_approvals_db_path_with_spaces_and_special_characters(tmp_path, capsys):
    special_dir = tmp_path / "dir with spaces & stuff"
    special_dir.mkdir()
    db_file = special_dir / "vos cus#db.sqlite"
    conn = connect_db(str(db_file))
    initialize_db(conn)
    conn.close()

    code, _, _ = _run(capsys, _approvals_argv("list", db=db_file))
    assert code == 0


# ---------------------------------------------------------------------------
# Failure handling (2)
# ---------------------------------------------------------------------------


def test_approvals_database_failure_returns_exit_1(db_path, capsys, monkeypatch):
    def _boom(self, *, limit=100):  # noqa: ARG001
        raise DatabaseError("simulated failure")

    monkeypatch.setattr(DatabaseService, "list_pending_approvals", _boom)
    code, _, err = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 1
    assert "error:" in err


def test_approvals_internal_error_does_not_leak_exception_message(db_path, capsys, monkeypatch):
    marker = "super-secret-internal-detail"

    def _boom(self, *, limit=100):  # noqa: ARG001
        raise RuntimeError(marker)

    monkeypatch.setattr(DatabaseService, "list_pending_approvals", _boom)
    code, out, err = _run(capsys, _approvals_argv("list", db=db_path))
    assert code == 1
    assert marker not in out
    assert marker not in err


# ---------------------------------------------------------------------------
# Edge cases (Task 4.7)
# ---------------------------------------------------------------------------


def test_approvals_list_invalid_limit_returns_exit_2(db_path, capsys):
    """A --limit outside the accepted range is a usage error (exit 2)."""
    code, _, err = _run(capsys, _approvals_argv("list", "--limit", "0", db=db_path))
    assert code == 2
    assert "error:" in err


def test_approvals_approve_missing_database_returns_exit_1(tmp_path, capsys):
    """approve against a nonexistent DB fails closed (exit 1), never creating it."""
    missing = tmp_path / "does-not-exist.db"
    code, _, err = _run(
        capsys, _approvals_argv("approve", str(uuid4()), "--reason", "ok", db=missing)
    )
    assert code == 1
    assert "error:" in err
    assert not missing.exists()


def test_approvals_approve_database_failure_returns_exit_1(db_path, capsys, monkeypatch):
    def _boom(self, **kwargs):  # noqa: ARG001
        raise DatabaseError("simulated resolve failure")

    monkeypatch.setattr(DatabaseService, "resolve_approval", _boom)
    code, _, err = _run(
        capsys, _approvals_argv("approve", str(uuid4()), "--reason", "ok", db=db_path)
    )
    assert code == 1
    assert "error:" in err


def test_approvals_approve_internal_error_does_not_leak_message(db_path, capsys, monkeypatch):
    marker = "resolve-internal-secret"

    def _boom(self, **kwargs):  # noqa: ARG001
        raise RuntimeError(marker)

    monkeypatch.setattr(DatabaseService, "resolve_approval", _boom)
    code, out, err = _run(
        capsys, _approvals_argv("approve", str(uuid4()), "--reason", "ok", db=db_path)
    )
    assert code == 1
    assert marker not in out
    assert marker not in err
