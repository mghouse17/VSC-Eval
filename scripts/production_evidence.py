"""Verify persisted evidence for one completed production-agent workflow."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from voscus.db.audit_hash import verify_audit_chain


def _row(connection: sqlite3.Connection, query: str, values: tuple[str, ...]):
    result = connection.execute(query, values).fetchone()
    if result is None:
        raise RuntimeError("required evidence row is missing")
    return result


def _collect_operation_ids(value: object) -> set[str]:
    if isinstance(value, dict):
        found = {
            item for key, item in value.items()
            if key == "operation_id" and isinstance(item, str)
        }
        for item in value.values():
            found.update(_collect_operation_ids(item))
        return found
    if isinstance(value, list):
        found: set[str] = set()
        for item in value:
            found.update(_collect_operation_ids(item))
        return found
    return set()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--operation-id", action="append", required=True)
    parser.add_argument("--github-execution-id", required=True)
    parser.add_argument("--approval-id", action="append", required=True)
    parser.add_argument("--github-action-id", required=True)
    parser.add_argument("--github-decision-id", required=True)
    parser.add_argument("--expected-reviewer", required=True)
    parser.add_argument("--secret-file", action="append", default=[])
    return parser


def main() -> int:  # pylint: disable=too-many-branches,too-many-locals
    args = _parser().parse_args()
    database = Path(args.db).resolve(strict=True)
    connection = sqlite3.connect(f"file:{database.as_posix()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")

    audit = verify_audit_chain(connection)
    if not audit.valid:
        raise RuntimeError(f"audit chain invalid: {audit.failure_reason}")
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise RuntimeError("foreign-key check failed")

    session = _row(
        connection,
        "SELECT status, ended_at FROM sessions WHERE session_id = ?",
        (args.session_id,),
    )
    if session["status"] != "completed" or session["ended_at"] is None:
        raise RuntimeError("workflow session is not completed")
    run = _row(
        connection,
        "SELECT session_id, status, completed_at FROM runs WHERE run_id = ?",
        (args.run_id,),
    )
    if (run["session_id"], run["status"]) != (args.session_id, "succeeded"):
        raise RuntimeError("workflow run is not linked and succeeded")
    if run["completed_at"] is None:
        raise RuntimeError("workflow run has no completion timestamp")

    linked = connection.execute(
        "SELECT execution_id, action_id, decision_id, status, metadata_json "
        "FROM executions "
        "WHERE session_id = ? AND run_id = ?",
        (args.session_id, args.run_id),
    ).fetchall()
    if not linked or any(item["status"] != "succeeded" for item in linked):
        raise RuntimeError("not every linked execution succeeded")
    by_id = {item["execution_id"]: item for item in linked}
    github = by_id.get(args.github_execution_id)
    if github is None or (
        github["action_id"], github["decision_id"]
    ) != (args.github_action_id, args.github_decision_id):
        raise RuntimeError("GitHub action/decision/execution linkage is invalid")

    operation_ids: set[str] = set()
    for item in linked:
        operation_ids.update(_collect_operation_ids(json.loads(item["metadata_json"])))
    placeholders = ",".join("?" for _item in by_id)
    for item in connection.execute(
        f"SELECT metadata_json FROM audit_log WHERE execution_id IN ({placeholders})",
        tuple(by_id),
    ):
        operation_ids.update(_collect_operation_ids(json.loads(item["metadata_json"])))
    for item in connection.execute(
        f"SELECT outcome_envelope_json FROM operation_ledger "
        f"WHERE execution_id IN ({placeholders}) AND status = 'succeeded'",
        tuple(by_id),
    ):
        operation_ids.update(
            _collect_operation_ids(json.loads(item["outcome_envelope_json"]))
        )
    missing = sorted(set(args.operation_id) - operation_ids)
    if missing:
        raise RuntimeError(f"expected guarded-operation evidence is missing ({len(missing)})")

    approvals = []
    for approval_id in args.approval_id:
        approval = _row(
            connection,
            "SELECT status, reviewer, identity_source, authorization_consumed_at, "
            "authorization_execution_id FROM escalations WHERE escalation_id = ?",
            (approval_id,),
        )
        if (
            approval["status"] != "approved"
            or approval["reviewer"] != args.expected_reviewer
            or approval["identity_source"] != "api_authenticated"
            or approval["authorization_consumed_at"] is None
            or approval["authorization_execution_id"] not in by_id
        ):
            raise RuntimeError("approval provenance or consumption is invalid")
        approvals.append(approval_id)

    snapshot = sqlite3.connect(":memory:")
    connection.backup(snapshot)
    serialized = snapshot.serialize()
    snapshot.close()
    for secret_file in args.secret_file:
        secret = Path(secret_file).read_bytes().strip()
        if not secret:
            raise RuntimeError("secret evidence file is empty")
        if secret in serialized:
            raise RuntimeError("credential bytes found in evidence database")
    connection.close()

    print(json.dumps({
        "approvals": len(approvals),
        "audit_chain": "valid",
        "credential_scan": "clear",
        "executions_linked": len(linked),
        "foreign_keys": "valid",
        "operations_verified": len(args.operation_id),
        "run_status": "succeeded",
        "session_status": "completed",
        "workflow": "production-agent-v1",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
