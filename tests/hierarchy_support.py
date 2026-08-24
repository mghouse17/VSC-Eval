"""Helpers for tests that must write hierarchy states migration 033 forbids.

Migration 033 made partial, dangling, and cross-hierarchy linkage impossible to
write. Some tests still need such rows — not to assert they are *writable*, but
to prove the read side refuses them if they somehow exist: a database migrated
from before 033, or one damaged out of band. Deleting those tests because the
write path improved would remove exactly the defense-in-depth they document.

:func:`legacy_hierarchy_writes` reopens that door for one block, deliberately
and visibly, so a test that depends on forbidden state says so at the call site
instead of quietly relying on a missing constraint.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

__all__ = ["legacy_hierarchy_writes", "HIERARCHY_GUARD_TRIGGERS"]

# Every hierarchy/ownership guard installed by migrations 033 and 038. Matched
# by name so corruption-read tests can still simulate pre-guard state.
HIERARCHY_GUARD_TRIGGERS = (
    "actions_hierarchy_must_be_one_tree_insert",
    "actions_hierarchy_must_be_one_tree_update",
    "decisions_hierarchy_must_be_one_tree_insert",
    "decisions_hierarchy_must_be_one_tree_update",
    "actions_hierarchy_is_immutable_once_linked",
    "decisions_hierarchy_is_immutable_once_linked",
    "sessions_project_is_immutable",
    "runs_hierarchy_is_immutable",
    "decisions_action_is_immutable",
    "sessions_api_ownership_is_immutable_once_set",
    "runs_api_ownership_is_immutable_once_set",
)


@contextmanager
def legacy_hierarchy_writes(conn: sqlite3.Connection) -> Iterator[None]:
    """Temporarily allow hierarchy states that migrations 033/038 forbid.

    Drops 033's guard triggers and suspends CHECK enforcement for the duration,
    then restores both from ``sqlite_master`` so the restoration cannot drift
    from the migration's own definitions.

    Foreign keys are left ON: a dangling reference is a different failure from
    an inconsistent one, and tests that want a dangling id should say so.

    Use only to simulate pre-033 or externally corrupted data. Never to make a
    production code path's write succeed — if that is what a test needs, the
    code path is wrong, not the constraint.
    """
    saved = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN "
        f"({','.join('?' * len(HIERARCHY_GUARD_TRIGGERS))})",
        HIERARCHY_GUARD_TRIGGERS,
    ).fetchall()
    conn.execute("PRAGMA ignore_check_constraints = ON")
    for row in saved:
        conn.execute(f"DROP TRIGGER {row['name']}")  # nosec B608 - names from sqlite_master
    try:
        yield
    finally:
        for row in saved:
            conn.execute(row["sql"])
        conn.execute("PRAGMA ignore_check_constraints = OFF")
