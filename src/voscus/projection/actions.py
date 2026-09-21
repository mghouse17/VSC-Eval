"""The Action read model: an Action with its Decisions and its causal parent.

**An Action has one *or more* Decisions.** Every re-evaluation appends a new
immutable Decision referencing the same ``action_id``, and there is no unique
constraint saying otherwise (docs/domain-model.md §6). A read model carrying "the
Decision" would therefore pick one of several nondeterministically, so this one
carries ``decisions`` — all of them, deterministically ordered.

**All Decisions are returned, not only the matching ones.** A filtered read and
an unfiltered read of the same Action produce the same body, so the response
never depends on how the caller reached it. Filtering happens in the query, in
the ``EXISTS`` clause; it selects *which Actions*, never which of an Action's
Decisions are shown.

**Risk is validated, never defaulted.** A Decision with no ``overall_risk``
reports ``risk_level: null`` and matches no band. A Decision whose stored risk is
*malformed* raises: an unreadable risk is not a low risk, and silently banding it
is the one outcome a governance record must never produce. The consequence is
explicit -- an Action whose only Decision carries malformed risk is omitted from
a *filtered* result (the SQL guard yields NULL, matching nothing) but *fails* on
an unfiltered read. That asymmetry is intended: the filtered path never had to
render it, and the unfiltered path must not pretend it is fine.

**Parentage comes from ``PARENT_OF``, batched.** ``action_relationships`` is the
sole authoritative representation; there is no ``actions.parent_action_id`` and
there never will be. The parent map is fetched for the whole page in one query,
because asking per row is the N+1 that makes a timeline-shaped read quadratic.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from voscus.db.action_relationships import parents_for
from voscus.domain.risk import parse_overall_risk
from voscus.domain_model.common import format_utc
from voscus.domain_model.decision import risk_level_for_score
from voscus.projection.schema_versions import assert_no_ambiguous_version_field

__all__ = ["action_read_models", "decisions_for"]


def decisions_for(
    conn: sqlite3.Connection, action_ids, *, project_id: str,
) -> dict[str, list[dict[str, Any]]]:
    """Every Decision of each Action, in ONE query, deterministically ordered.

    Ordered by normalized ``created_at`` then ``decision_id``: re-evaluations of
    one Action are frequently recorded in the same whole second (the column is
    written by ``DEFAULT CURRENT_TIMESTAMP``), so without the id tiebreak their
    order would be arbitrary and a client diffing two responses would see them
    shuffle.

    Project-scoped: a Decision reaches its Project through its own linkage
    column, so this cannot return Decisions from another Project even if an
    Action id were guessed.
    """
    ids = list(dict.fromkeys(action_ids))
    if not ids:
        return {}
    placeholders = ", ".join("?" * len(ids))
    grouped: dict[str, list[dict[str, Any]]] = {action_id: [] for action_id in ids}
    rows = conn.execute(
        f"""SELECT decision_id, action_id, decision, risk_scores_json, created_at
              FROM decisions
             WHERE project_id = ? AND action_id IN ({placeholders})
             ORDER BY strftime('%Y-%m-%d %H:%M:%f', created_at) ASC,
                      decision_id ASC""",  # nosec B608 - placeholders only
        (project_id, *ids),
    ).fetchall()
    for row in rows:
        # parse_overall_risk RAISES on a malformed blob rather than returning a
        # default. That is deliberate: see the module docstring.
        score = parse_overall_risk(row["risk_scores_json"])
        grouped[row["action_id"]].append({
            "decision_id": row["decision_id"],
            "outcome": row["decision"],
            "risk_score": score,
            "risk_level": None if score is None else risk_level_for_score(score),
            "created_at": format_utc(row["created_at"], name="created_at"),
        })
    return grouped


def action_read_models(
    conn: sqlite3.Connection, rows, *, project_id: str,
) -> list[dict[str, Any]]:
    """Compose the read model for a page of Action rows.

    **A fixed two queries**, whatever the page size: one batched Decision fetch
    and one batched parent fetch. Neither the page query above nor this
    enrichment joins one-to-many, so no driving row is ever duplicated.
    """
    action_ids = [row["action_id"] for row in rows]
    decisions = decisions_for(conn, action_ids, project_id=project_id)
    parents = parents_for(conn, action_ids, project_id=project_id)

    models = []
    for row in rows:
        action_id = row["action_id"]
        model = {
            "action_id": action_id,
            "agent_id": row["agent_id"],
            "action_type": row["action_type"],
            "target_system": row["target_system"],
            "target_resource": row["target_resource"],
            "project_id": row["project_id"],
            "session_id": row["session_id"],
            "run_id": row["run_id"],
            # `created_at`, never `timestamp`: the latter is caller-supplied and
            # is never read as evidence of when anything happened.
            "created_at": format_utc(row["created_at"], name="created_at"),
            "parent_action_id": parents.get(action_id),
            "decisions": decisions.get(action_id, []),
        }
        # The body carries an Action payload version AND Decision records, whose
        # `schema_version` means a different axis. A bare `schema_version` here
        # would not say which, so the projection asserts it emits none.
        assert_no_ambiguous_version_field(model)
        models.append(model)
    return models
