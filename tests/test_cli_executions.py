"""Tests for the read-only `voscus executions get` CLI command."""

from __future__ import annotations

import json
import uuid

import pytest

from tests.factories import make_action, make_policy_set
from voscus import cli
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.orchestrator import evaluate_action


def _run(capsys, argv):
    exit_code = cli.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def _seed_execution(db_path, **create_over) -> str:
    conn = connect_db(str(db_path))
    initialize_db(conn)
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4())
    result = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _esc = db.persist_evaluation(
        action=action, evaluation=result, request_id="seed"
    )
    kwargs = {
        "action_id": action_id, "decision_id": decision_id,
        "executor_type": "claude_code", "executor_id": "tool-1", "request_id": "r1",
        "idempotency_key": f"idem-{uuid.uuid4()}",
    }
    kwargs.update(create_over)
    execution = ExecutionService(conn).create_execution(**kwargs)
    conn.close()
    return execution.execution_id


def test_get_human_output(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    eid = _seed_execution(db)
    code, out, _err = _run(capsys, ["executions", "get", eid, "--db", str(db)])
    assert code == 0
    assert eid in out
    assert "Status:" in out
    assert "pending" in out


def test_get_json_output(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    eid = _seed_execution(db)
    code, out, _err = _run(capsys, ["executions", "get", eid, "--db", str(db), "--json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["execution_id"] == eid
    assert payload["status"] == "pending"
    assert "metadata" not in payload  # hidden by default
    assert "request_fingerprint" not in payload  # never surfaced


def test_metadata_hidden_by_default_shown_with_flag(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    eid = _seed_execution(db, metadata={"secret_key": "sensitive"})

    _c, out, _e = _run(capsys, ["executions", "get", eid, "--db", str(db), "--json"])
    assert "secret_key" not in out
    assert "metadata" not in json.loads(out)

    _c2, out2, _e2 = _run(
        capsys, ["executions", "get", eid, "--db", str(db), "--json", "--show-metadata"]
    )
    assert json.loads(out2)["metadata"] == {"secret_key": "sensitive"}


def test_not_found_exit_3(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    _seed_execution(db)
    code, _out, err = _run(capsys, ["executions", "get", str(uuid.uuid4()), "--db", str(db)])
    assert code == 3
    assert "not found" in err.lower()


def test_invalid_id_exit_2(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    _seed_execution(db)
    code, _out, _err = _run(capsys, ["executions", "get", "not-a-uuid", "--db", str(db)])
    assert code == 2


def test_db_unavailable_exit_1(tmp_path, capsys):
    missing = tmp_path / "nope.db"
    code, _out, _err = _run(
        capsys, ["executions", "get", str(uuid.uuid4()), "--db", str(missing)]
    )
    assert code == 1


def test_untrusted_text_is_sanitized(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    # A control/escape sequence in an operator-visible field must be escaped,
    # never emitted raw (it could otherwise inject terminal control sequences).
    eid = _seed_execution(db, executor_id="tool\x1b[31m\ninjected")
    code, out, _err = _run(capsys, ["executions", "get", eid, "--db", str(db)])
    assert code == 0
    assert "\x1b" not in out           # raw ESC never emitted
    assert "\\x1b" in out              # escaped form present


def test_command_is_read_only(tmp_path, capsys):
    db = tmp_path / "voscus.db"
    eid = _seed_execution(db)
    _run(capsys, ["executions", "get", eid, "--db", str(db)])
    conn = connect_db(str(db))
    execution = ExecutionService(conn).get_execution(eid)
    assert execution.status.value == "pending"  # unchanged by inspection
    conn.close()


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
