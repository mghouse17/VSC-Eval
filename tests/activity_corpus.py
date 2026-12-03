"""A record corpus whose stored timestamps deliberately mix both shapes.

Chunk C's read model orders and compares instants that are **not stored in one
form**. Managed writers emit ISO-8601 with an explicit ``+00:00``; every column
filled by SQLite's ``DEFAULT CURRENT_TIMESTAMP`` carries ``'YYYY-MM-DD
HH:MM:SS'`` -- space separated, no offset. Text order disagrees with time order
across that boundary: once two values share a date prefix, ``' '`` (0x20) sorts
before ``'T'`` (0x54), so a space-form 14:00 compares as *earlier* than an ISO
13:00.

A fixture built only from the service layer would contain one shape and would
pass against an implementation that compares strings. This module exists so the
ordering, cursor and activity tests all run against records that would actually
expose that bug -- and so they run against the *same* corpus, rather than each
re-deriving a slightly different one.

``+05:30`` and ``-05:00`` rows are included too: an offset that is neither UTC
nor a whole number of hours proves normalization *converts* rather than merely
relabelling, which a ``+00:00``-only corpus cannot distinguish.

The year is **2099** on purpose. A Run's own ``started_at``/``updated_at`` are
stamped at wall-clock now, so a corpus dated in the past would be dominated by
them and every Run would report the same instant -- the fixture would still be
green while proving nothing about the Action timestamps it exists to vary. This
mirrors the ``FUTURE`` sentinel ``tests/test_last_activity.py`` already uses.

Everything here writes through raw SQL on purpose. The point is to reproduce
rows a production writer would not create today but that a migrated Phase 1
database can legitimately contain, so the readers are held to the data that
exists rather than to the data the current writers happen to emit.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from voscus.db.lifecycle_service import SessionRunLifecycleService

__all__ = [
    "MIXED_SHAPE_INSTANTS",
    "SORT_KEY_GUARD_TRIGGERS",
    "CorpusRun",
    "insert_action_at",
    "seed_mixed_timestamp_runs",
    "unguarded_sort_key_writes",
]

# Migration 042's BEFORE INSERT guards, matched by name -- the same approach
# ``tests/hierarchy_support.py`` uses for 033/038.
SORT_KEY_GUARD_TRIGGERS = (
    "projects_created_at_is_sortable",
    "sessions_started_at_is_sortable",
    "runs_created_at_is_sortable",
    "actions_created_at_is_sortable",
    "escalations_created_at_is_sortable",
)


@contextmanager
def unguarded_sort_key_writes(conn: sqlite3.Connection) -> Iterator[None]:
    """Temporarily allow an unreadable cursor sort key.

    Migration 042 makes such a row impossible to insert, and its preflight
    refuses to migrate a database that already contains one -- so after 042 the
    only way one exists is if a later migration relaxes a guard by name. That is
    exactly the scenario the readers' fail-closed behaviour is defence in depth
    against, and it cannot be exercised without suspending the guard.

    Triggers are restored from ``sqlite_master``, so the restoration cannot drift
    from the migration's own definitions.

    Use only to simulate pre-042 or externally corrupted data -- never to make a
    production write succeed. If a shipped writer needs this, the writer is
    wrong, not the guard.
    """
    saved = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN "
        f"({','.join('?' * len(SORT_KEY_GUARD_TRIGGERS))})",
        SORT_KEY_GUARD_TRIGGERS,
    ).fetchall()
    for row in saved:
        conn.execute(f"DROP TRIGGER {row['name']}")  # nosec B608 - from sqlite_master
    try:
        yield
    finally:
        for row in saved:
            conn.execute(row["sql"])

# Eight spellings of six instants, ordered here from oldest to newest by INSTANT.
# Text-sorting this list produces a different order, which is the whole point.
#
#   index  spelling                             real UTC instant
#     0    2099-03-01 08:00:00      (space)     08:00
#     1    2099-03-01T09:30:00+00:00 (ISO)      09:30
#     2    2099-03-01T15:30:00+05:30 (offset)   10:00
#     3    2099-03-01 11:00:00      (space)     11:00
#     4    2099-03-01T07:00:00-05:00 (offset)   12:00
#     5    2099-03-01T13:00:00.250000+00:00     13:00.250
MIXED_SHAPE_INSTANTS: tuple[str, ...] = (
    "2099-03-01 08:00:00",
    "2099-03-01T09:30:00+00:00",
    "2099-03-01T15:30:00+05:30",
    "2099-03-01 11:00:00",
    "2099-03-01T07:00:00-05:00",
    "2099-03-01T13:00:00.250000+00:00",
)


@dataclass(frozen=True)
class CorpusRun:
    """One Run of the corpus and the Action instant attached to it."""

    session_id: str
    run_id: str
    stored_timestamp: str


def insert_action_at(
    conn: sqlite3.Connection,
    *,
    action_id: str,
    created_at: str,
    project_id: str,
    session_id: str,
    run_id: str,
    agent_id: str = "agent-1",
) -> None:
    """Insert a fully linked Action whose ``created_at`` is written verbatim.

    ``created_at`` bypasses the column default deliberately -- that default is
    the only reason the space-separated shape exists in the wild, and a corpus
    that cannot reproduce it cannot test against it.

    ``timestamp`` (the caller-supplied field) is fixed and never read as
    evidence; only ``created_at`` counts as activity.
    """
    conn.execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json, created_at,
               project_id, session_id, run_id
           ) VALUES (?, '2020-01-01T00:00:00+00:00', ?, 'file_write', 'filesystem',
                     '/tmp/corpus', '{}', ?, ?, ?, ?)""",
        (action_id, agent_id, created_at, project_id, session_id, run_id),
    )


def seed_mixed_timestamp_runs(
    conn: sqlite3.Connection,
    *,
    project_key: str,
    agent_id: str = "agent-1",
    instants: tuple[str, ...] = MIXED_SHAPE_INSTANTS,
) -> list[CorpusRun]:
    """One Session+Run per instant, each carrying an Action stamped with it.

    Returned in the order of ``instants`` -- i.e. oldest instant first -- so a
    test can state its expected ordering against real time rather than against
    whatever order the ids happened to sort in.
    """
    service = SessionRunLifecycleService(conn)
    created: list[CorpusRun] = []
    for index, stored in enumerate(instants):
        session, _ = service.start_session(
            agent_id=agent_id, project_scope=project_key,
            agent_name="corpus", metadata={}, operation_key=f"corpus-s-{index}",
        )
        run, _ = service.start_run(
            session.session_id, agent_id=agent_id, project_scope=project_key,
            objective="corpus", metadata={}, operation_key=f"corpus-r-{index}",
        )
        insert_action_at(
            conn, action_id=f"corpus-action-{index}", created_at=stored,
            project_id=session.project_id, session_id=session.session_id,
            run_id=run.run_id, agent_id=agent_id,
        )
        # Committed inside the loop, not once at the end. The raw INSERT opens an
        # implicit transaction, and the next iteration's ``start_session`` issues
        # ``BEGIN IMMEDIATE`` -- which SQLite refuses while one is already open.
        conn.commit()
        created.append(CorpusRun(session.session_id, run.run_id, stored))
    return created
