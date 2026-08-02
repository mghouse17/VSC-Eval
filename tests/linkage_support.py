"""Persisting the action/decision rows that audit linkage now requires.

Connector audit events carry real ``action_id``/``decision_id`` columns, and
``audit_log`` has foreign keys to ``actions`` and ``decisions``. Tests that mint
a capability directly used to pass placeholders like ``action_id="act"``, which
worked only while the executor discarded them.

Those placeholders now fail the foreign key — which is the linkage doing its
job. The fix is for fixtures to supply genuine rows, never for the executor to
go back to writing ``action_id=None``.
"""

from __future__ import annotations

import sqlite3
from uuid import uuid4

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.store import record_action, record_decision
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.types import FinalDecision, PolicyDecision

__all__ = ["persist_action_and_decision", "decision_result_for"]

_POLICY_VERSION = "2026.06.09"


def decision_result_for(decision: str = "ESCALATE") -> DecisionResult:
    """A DecisionResult carrying the given final decision."""
    final = FinalDecision(decision)
    return DecisionResult(
        decision=final,
        triggered_rules=("rule-1",),
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="fixture",
        policy_decision=PolicyDecision(decision),
        risk_threshold_triggered=None,
        policy_version=_POLICY_VERSION,
    )


def persist_action_and_decision(
    conn: sqlite3.Connection, *, decision: str = "ESCALATE"
) -> tuple[str, str]:
    """Insert a real action + decision. Returns ``(action_id, decision_id)``.

    Committed on its own so a later rollback in the code under test cannot take
    the linkage rows with it — a capability minted against them must stay valid.
    """
    with conn:
        # A fresh id per call: make_action() defaults to a FIXED action id, so a
        # second call in the same test would collide on actions.action_id.
        action_id = record_action(conn, make_action(id=uuid4()))
        decision_id = record_decision(conn, action_id, decision_result_for(decision))
    return action_id, decision_id
