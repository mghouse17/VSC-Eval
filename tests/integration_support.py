"""Shared builders and assertion helpers for the cross-system integration suite.

Used only by tests/test_integration_*.py (Task 4.6). These helpers compose
REAL production components — HMAC verification, GitHub normalization, the
canonical engine entry point, and DatabaseService persistence — with no mocks.

There is no HTTP webhook route yet; process_github_event() is the same
composition a future route would run, exercised in-process.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from pathlib import Path
from typing import Any, NamedTuple

from voscus import cli
from voscus.connectors.github import GitHubConnector, GitHubWebhookVerifier, VerifiedGitHubEvent
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicySet
from voscus.engine.provenance import CONNECTOR_OBSERVED

WEBHOOK_SECRET = "integration-suite-webhook-secret"
INTEGRATION_POLICY_PATH = "tests/fixtures/policies/integration_github.yaml"
DEFAULT_POLICY_PATH = "policies/default.yaml"

# Synthetic secret-like value. It travels as a CHANGED-FILE PATH: GitHub push
# webhooks carry file paths and commit metadata, never file contents/patches,
# so the secret golden proves payload-metadata enforcement — not diff scanning.
SECRET_PLACEHOLDER = "integration-test-placeholder"
SECRET_METADATA_FILE_PATH = f"config/password={SECRET_PLACEHOLDER}.conf"
AUTH_FILE_PATH = "src/auth/login.py"
BENIGN_FILE_PATHS = ("README.md", "src/utils/helpers.py")

PIPELINE_TABLES = ("actions", "decisions", "escalations", "audit_log")


def make_push_payload(
    *,
    modified: tuple[str, ...] = (),
    added: tuple[str, ...] = (),
    removed: tuple[str, ...] = (),
    forced: bool = False,
    repository: str = "octocat/hello-world",
    repo_id: int = 12345678,
    sender: str = "octocat",
    ref: str = "refs/heads/main",
) -> dict[str, Any]:
    """Build a deterministic GitHub push webhook payload (tests/fixtures/github/push.json shape)."""
    return {
        "ref": ref,
        "before": "a" * 40,
        "after": "b" * 40,
        "forced": forced,
        "repository": {
            "id": repo_id,
            "full_name": repository,
            "private": False,
            "default_branch": "main",
            "owner": {"login": sender},
        },
        "sender": {"login": sender},
        "commits": [
            {
                "id": "b" * 40,
                "message": "Integration suite commit",
                "added": list(added),
                "modified": list(modified),
                "removed": list(removed),
            }
        ],
        "head_commit": {"id": "b" * 40, "timestamp": "2026-07-01T12:30:00Z"},
        "pusher": {"name": sender},
    }


def sign_github_body(body: bytes, secret: str = WEBHOOK_SECRET) -> str:
    """Compute the X-Hub-Signature-256 header value for a raw webhook body."""
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def verify_github_event(
    payload: dict[str, Any],
    *,
    delivery_id: str,
    event_type: str = "push",
    secret: str = WEBHOOK_SECRET,
) -> VerifiedGitHubEvent:
    """Serialize, sign, and run REAL HMAC verification over a webhook payload."""
    body = json.dumps(payload).encode("utf-8")
    return GitHubWebhookVerifier(secret).verify(
        raw_body=body,
        signature_header=sign_github_body(body, secret),
        event_type=event_type,
        delivery_id=delivery_id,
    )


class ProcessedEvent(NamedTuple):
    """Everything a test needs to assert one pipeline run across boundaries."""

    action: Action
    observation: ConnectorObservation
    result: EvaluationResult
    action_id: str
    decision_id: str
    escalation_id: str | None


def process_github_event(
    svc: DatabaseService,
    policy_set: PolicySet,
    *,
    payload: dict[str, Any],
    delivery_id: str,
    event_type: str = "push",
    secret: str = WEBHOOK_SECRET,
) -> ProcessedEvent:
    """Run the full authenticated pipeline: verify -> normalize -> evaluate -> persist.

    Single normalization path: the ONE Action produced by normalize_event flows
    through both evaluation and persistence, so the persisted rows describe
    exactly the action that was evaluated — never a re-normalized parallel copy.
    """
    event = verify_github_event(
        payload, delivery_id=delivery_id, event_type=event_type, secret=secret
    )
    action, observation = GitHubConnector().normalize_event(
        event.event_type, event.payload, delivery_id=event.delivery_id
    )
    result = evaluate_action(
        action=action,
        policy_set=policy_set,
        observation=observation,
        facts_source=CONNECTOR_OBSERVED,
    )
    action_id, decision_id, escalation_id = svc.persist_evaluation(action, evaluation=result)
    return ProcessedEvent(action, observation, result, action_id, decision_id, escalation_id)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------


def make_file_db(tmp_path: Path, name: str = "voscus.db") -> Path:
    """Create an initialized file-backed database (CLI-visible, unlike :memory:)."""
    path = tmp_path / name
    conn = connect_db(str(path))
    initialize_db(conn)
    conn.close()
    return path


def count_rows(conn: sqlite3.Connection, table: str) -> int:
    if table not in PIPELINE_TABLES:  # test-owned allowlist, never caller input
        raise ValueError(f"unexpected table {table!r}")
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def table_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Row counts of every pipeline table, for before/after no-write assertions."""
    return {table: count_rows(conn, table) for table in PIPELINE_TABLES}


def assert_chain_valid(svc: DatabaseService) -> None:
    verification = svc.verify_audit_chain()
    assert verification.valid is True, (
        f"audit chain invalid: {verification.failure_reason} "
        f"at {verification.first_failure_audit_id}"
    )


def run_cli(capsys, argv: list[str]) -> tuple[int, str, str]:
    """Invoke cli.main(argv) in-process, returning (exit_code, stdout, stderr)."""
    exit_code = cli.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def tamper_hash_covered_column(
    conn: sqlite3.Connection,
    *,
    event_type: str = "decision_recorded",
    column: str = "actor_id",
    value: str = "mallory",
) -> str:
    """Modify one hash-covered audit column while keeping the schema current.

    No hardcoded migration SQL: the live append-only trigger definition is
    captured from sqlite_master and re-executed verbatim after the UPDATE, so
    this helper cannot drift from the real schema. The trigger MUST be
    recreated — the CLI's is_schema_current() gate validates trigger presence
    and SQL before chain verification ever runs.

    Returns the audit_id of the tampered row.
    """
    trigger_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'prevent_audit_log_update'"
    ).fetchone()
    assert trigger_row is not None and trigger_row["sql"], "append-only update trigger not found"
    trigger_sql = trigger_row["sql"]

    target = conn.execute(
        "SELECT audit_id FROM audit_log WHERE event_type = ? ORDER BY rowid LIMIT 1",
        (event_type,),
    ).fetchone()
    assert target is not None, f"no {event_type} audit row available to tamper with"
    audit_id = target["audit_id"]

    # column comes from a fixed test-owned set (hash-covered canonical fields),
    # never from caller input — the f-string is safe here.
    conn.execute("DROP TRIGGER prevent_audit_log_update")
    conn.execute(f"UPDATE audit_log SET {column} = ? WHERE audit_id = ?", (value, audit_id))
    conn.execute(trigger_sql)
    conn.commit()
    return audit_id
