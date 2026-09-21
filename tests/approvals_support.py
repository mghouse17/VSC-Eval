"""Shared helpers for the Approval Lifecycle API tests."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from voscus.app import create_app
from voscus.config import Config
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.agent_runtime_support import ACTOR, fs_connector
from tests.factories import make_action, make_policy_set
from voscus.engine.orchestrator import evaluate_action

ADMIN_KEY = "admin-secret"
# Cursor pagination is signed, so the key is required wherever a list endpoint is
# exercised. 32 bytes, matching voscus.db.cursor.MIN_SIGNING_KEY_BYTES.
CURSOR_KEY = "test-cursor-signing-key-32-bytes!"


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
        VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY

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


def seed_at(svc, workspace: Path, *, created_at: str, expires_at: str | None = None) -> str:
    """Record a pending approval that was *raised* at ``created_at``.

    Not "seed one and then backdate it". Migration 041 makes
    ``escalations.created_at`` immutable -- an approval's request time is
    evidence -- and the pair (``created_at``, ``expires_at``) is validated as
    ``expires_at >= created_at``, so editing either in place is refused and
    delete-and-reinsert is blocked by the ``audit_log.escalation_id`` foreign
    key.

    The honest way to express "this was raised in 2000" is to record it that
    way. The escalation is INSERTed with historical timestamps, which stays
    legal because the immutability trigger governs UPDATE: history may be
    *recorded*, never *rewritten*.

    The action and decision come from the ordinary persistence path and
    deliberately do NOT escalate, so exactly one escalation exists -- this one.
    Its role, urgency and policy_version mirror what the escalating path writes,
    so the row under test is shaped like one production would produce.
    """
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    _action_id, decision_id, escalation_id = svc.persist_evaluation(
        action, evaluation, f"req-{created_at}",
    )
    assert escalation_id is None, "this helper supplies its own escalation"

    eid = record_escalation_at(
        svc.connection, decision_id,
        created_at=created_at, expires_at=expires_at,
        policy_version=evaluation.decision_result.policy_version,
    )
    svc.connection.commit()
    return eid


def record_escalation_at(  # pylint: disable=too-many-arguments
    conn, decision_id: str, *, created_at: str, expires_at: str | None = None,
    role: str = "admin", urgency: str = "low", policy_version: str | None = None,
) -> str:
    """Record a pending escalation that was raised at ``created_at``.

    The one place tests build a *historical* approval. Migration 041 makes
    ``escalations.created_at`` immutable and pairs it with ``expires_at``
    (``expires_at >= created_at``), so the long-standing fixture idiom -- create
    an approval now, then rewrite both columns into the past -- is refused, and
    delete-and-reinsert is blocked by the ``audit_log.escalation_id`` foreign
    key. Simulating "this was raised an hour ago" means recording it that way.

    Timestamps use ``'%Y-%m-%d %H:%M:%S'`` because that is what ``store.py``
    writes for these columns and what the authorization checks compare against
    as text; an ISO value with its ``T`` separator would sort as "not yet
    expired" and quietly make an expiry test vacuous.

    The ``escalation_created`` audit event is appended exactly as
    ``store.create_escalation`` does, so the row is not merely present but
    accounted for -- an escalation with no creation evidence would leave the
    audit chain describing a history that skipped it.
    """
    from voscus.db.store import _insert_audit_event  # noqa: PLC0415

    eid = str(uuid4())
    conn.execute(
        """INSERT INTO escalations (
               escalation_id, decision_id, role, urgency, status,
               created_at, expires_at, policy_version
           ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)""",
        (eid, decision_id, role, urgency, created_at, expires_at, policy_version),
    )
    row = conn.execute(
        "SELECT action_id FROM decisions WHERE decision_id = ?", (decision_id,),
    ).fetchone()
    _insert_audit_event(
        conn, action_id=row["action_id"], decision_id=decision_id,
        escalation_id=eid, event_type="escalation_created",
        actor_type="system", actor_id="test-fixture",
    )
    return eid
