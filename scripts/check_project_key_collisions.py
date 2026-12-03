#!/usr/bin/env python3
"""Report historical project-scope collisions that block migration 031.

Migration 031 turns the caller-supplied ``project_scope`` into a globally
unique ``project_key``. Under the old model that namespace was
**agent-relative**, so this was entirely legal::

    agent_A + "production"  ->  project UUID A
    agent_B + "production"  ->  project UUID B

A global key cannot represent both, and 031 deliberately refuses to pick a
winner by row order. This script finds every such collision and prints enough
context to choose the surviving mapping **without querying SQLite by hand**.

Expect collisions on ``__default__``: every agent that ever ran without the
``X-Voscus-Project-ID`` header got its own auto-created Project under that
sentinel, so any deployment with two or more agents collides there.

``--inventory`` answers a different question on the same database: not "what
blocks 031" but "what Projects does this deployment actually have, and where did
each come from". Explicit provisioning arrived with 031/032, so a deployment
upgraded from Phase 1 carries Projects nobody deliberately created. That mode
lists every Project -- not only colliding ones -- with its keys, grants,
provenance and bound-record counts.

Exit codes
----------
0   no collisions; migration 031 may be applied  (always 0 for --inventory)
1   at least one collision; resolve before migrating
2   usage or database error
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from typing import Any

__all__ = ["find_collisions", "inventory_projects", "main"]


_COLLIDING_SCOPES = """
    SELECT project_scope
    FROM api_project_scopes
    GROUP BY project_scope
    HAVING COUNT(DISTINCT project_id) > 1
    ORDER BY project_scope ASC
"""

_CANDIDATES = """
    SELECT DISTINCT s.project_id, p.name, p.description, p.status,
           p.created_by, p.created_at
    FROM api_project_scopes AS s
    LEFT JOIN projects AS p ON p.project_id = s.project_id
    WHERE s.project_scope = ?
    ORDER BY p.created_at ASC, s.project_id ASC
"""

_GRANTED_AGENTS = """
    SELECT agent_id FROM api_project_scopes
    WHERE project_scope = ? AND project_id = ?
    ORDER BY agent_id ASC
"""

# Bound-record counts are usually the deciding factor: the Project with real
# history is the one to keep, and an empty one is safe to retire.
_COUNTED_TABLES = ("sessions", "runs", "actions", "decisions", "executions")


def _has_project_column(conn: sqlite3.Connection, table: str) -> bool:
    """Whether ``table`` exists at this schema version and carries project_id.

    Checked explicitly rather than by catching the resulting error: in this
    codebase ``except sqlite3.OperationalError`` is reserved for the single
    SQLITE_BUSY retry channel in ``voscus.retry_safe._loop`` (enforced by
    ``tests/test_retry_call_graph.py``). Swallowing it here would also swallow
    lock contention and turn a retryable condition into a wrong answer.
    """
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,),
    ).fetchone()
    if exists is None:
        return False
    return any(
        row["name"] == "project_id"
        for row in conn.execute(f"PRAGMA table_info('{table}')").fetchall()
    )


def _count_bound(conn: sqlite3.Connection, table: str, project_id: str) -> int:
    if not _has_project_column(conn, table):
        return -1  # table or column absent at this schema version
    row = conn.execute(
        f"SELECT COUNT(*) FROM {table} WHERE project_id = ?",  # nosec B608 - fixed names
        (project_id,),
    ).fetchone()
    return int(row[0])


def find_collisions(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return one entry per colliding project_scope, newest schema tolerated."""
    conn.row_factory = sqlite3.Row
    collisions: list[dict[str, Any]] = []
    for scope_row in conn.execute(_COLLIDING_SCOPES).fetchall():
        scope = scope_row["project_scope"]
        candidates: list[dict[str, Any]] = []
        for row in conn.execute(_CANDIDATES, (scope,)).fetchall():
            project_id = row["project_id"]
            candidates.append({
                "project_id": project_id,
                "name": row["name"],
                "description": row["description"],
                "status": row["status"],
                "created_by": row["created_by"],
                "created_at": row["created_at"],
                "granted_agents": [
                    r["agent_id"] for r in
                    conn.execute(_GRANTED_AGENTS, (scope, project_id)).fetchall()
                ],
                "bound_records": {
                    table: _count_bound(conn, table, project_id)
                    for table in _COUNTED_TABLES
                },
            })
        collisions.append({"project_key": scope, "candidates": candidates})
    return collisions


# Provenance classifications. Deliberately only as strong as the evidence.
#
# A key carrying create_idempotency_key was written by ProjectService, which is
# the only writer that sets it -- that is real evidence of explicit
# provisioning. A NULL there is NOT evidence of a migration-031 backfill: a raw
# alias inserted after 031 legally carries NULL too, and the test suite creates
# exactly those. Reporting such a row as "031-backfilled" would be a guess
# dressed as a finding, so it is named for what is actually known: nothing.
_EXPLICIT = "explicitly_provisioned"
_NO_PROVENANCE = "no_creation_provenance"
_UNAVAILABLE = "classification_unavailable"

_ALL_PROJECTS = """
    SELECT project_id, name, description, status, created_by, created_at,
           metadata_json
    FROM projects
    ORDER BY created_at ASC, project_id ASC
"""

_KEYS_FOR_PROJECT = """
    SELECT project_key, create_idempotency_key
    FROM project_keys
    WHERE project_id = ?
    ORDER BY project_key ASC
"""

_AGENTS_FOR_PROJECT = """
    SELECT DISTINCT agent_id
    FROM api_project_scopes
    WHERE project_id = ?
    ORDER BY agent_id ASC
"""


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,),
    ).fetchone() is not None


def inventory_projects(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every Project in the database, with keys, grants and provenance.

    Ordered by ``(created_at, project_id)`` so equal timestamps still sort
    deterministically -- two runs against an unchanged database produce
    byte-identical output, which is what makes this usable as a diffable record.

    Before migration 031 there is no ``project_keys`` table at all, so key
    listing and provenance are reported as ``classification_unavailable`` rather
    than inferred from the grant table. The grants themselves are still listed:
    they exist in both schema versions and say which agents could reach the
    Project.
    """
    conn.row_factory = sqlite3.Row
    has_keys = _table_exists(conn, "project_keys")
    has_grants = _table_exists(conn, "api_project_scopes")
    projects: list[dict[str, Any]] = []
    for row in conn.execute(_ALL_PROJECTS).fetchall():
        project_id = row["project_id"]
        if has_keys:
            keys = [
                {
                    "project_key": key["project_key"],
                    "provenance": (
                        _EXPLICIT if key["create_idempotency_key"] is not None
                        else _NO_PROVENANCE
                    ),
                }
                for key in conn.execute(_KEYS_FOR_PROJECT, (project_id,)).fetchall()
            ]
        else:
            keys = []
        projects.append({
            "project_id": project_id,
            "name": row["name"],
            "status": row["status"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            # Presence, not content: an inventory says which Projects predate a
            # field requirement, and dumping arbitrary metadata into an operator
            # report would leak whatever a caller put there.
            "has_description": bool(row["description"]),
            "has_metadata": (row["metadata_json"] or "{}").strip() not in ("", "{}"),
            "keys": keys,
            "keys_classified": has_keys,
            "granted_agents": (
                [r["agent_id"] for r in
                 conn.execute(_AGENTS_FOR_PROJECT, (project_id,)).fetchall()]
                if has_grants else []
            ),
            "bound_records": {
                table: _count_bound(conn, table, project_id)
                for table in _COUNTED_TABLES
            },
        })
    return projects


def _render_inventory(projects: list[dict[str, Any]]) -> str:
    if not projects:
        return "No Projects found in this database.\n"
    lines = [
        f"{len(projects)} Project(s).",
        "",
        "provenance is per KEY, and only as strong as the evidence:",
        f"  {_EXPLICIT}  key carries a creation idempotency key",
        f"  {_NO_PROVENANCE}   key carries none -- a 031 backfill OR a raw alias;",
        "                          the database cannot tell these apart",
        f"  {_UNAVAILABLE}  pre-031 schema: no project_keys table",
        "",
    ]
    for project in projects:
        agents = ", ".join(project["granted_agents"]) or "(none)"
        lines.append(f"project_id : {project['project_id']}")
        lines.append(f"  name        : {project['name']}")
        lines.append(f"  status      : {project['status']}")
        lines.append(f"  created     : {project['created_at']}  by {project['created_by']}")
        lines.append(f"  description : {'present' if project['has_description'] else 'absent'}")
        lines.append(f"  metadata    : {'present' if project['has_metadata'] else 'empty'}")
        if not project["keys_classified"]:
            lines.append(f"  keys        : {_UNAVAILABLE}")
        elif not project["keys"]:
            lines.append("  keys        : (none -- unreachable by any caller)")
        else:
            for key in project["keys"]:
                lines.append(
                    f"  key         : {key['project_key']!r}  [{key['provenance']}]"
                )
        lines.append(f"  agents      : {agents}")
        lines.append(f"  records     : {_format_counts(project['bound_records'])}")
        lines.append("")
    return "\n".join(lines)


def _format_counts(counts: dict[str, int]) -> str:
    parts = [
        f"{table}={value}" if value >= 0 else f"{table}=n/a"
        for table, value in counts.items()
    ]
    total = sum(value for value in counts.values() if value > 0)
    return f"{'  '.join(parts)}   (total {total})"


def _render(collisions: list[dict[str, Any]]) -> str:
    if not collisions:
        return (
            "No project-scope collisions found.\n"
            "Migration 031 can be applied to this database.\n"
        )
    lines = [
        f"{len(collisions)} project key(s) map to more than one Project.",
        "Migration 031 will refuse to run until each is resolved.",
        "",
        "For every key below, choose ONE Project to keep the key, and give the",
        "others a different key (or retire them). Bound-record counts are the",
        "usual tiebreaker: keep the Project with real history.",
        "",
    ]
    for collision in collisions:
        lines.append(f"project_key: {collision['project_key']!r}")
        for index, candidate in enumerate(collision["candidates"], start=1):
            agents = ", ".join(candidate["granted_agents"]) or "(none)"
            lines.append(f"  [{index}] project_id : {candidate['project_id']}")
            lines.append(f"      name       : {candidate['name']}")
            lines.append(f"      status     : {candidate['status']}")
            lines.append(f"      created    : {candidate['created_at']}"
                         f"  by {candidate['created_by']}")
            lines.append(f"      agents     : {agents}")
            lines.append(f"      records    : {_format_counts(candidate['bound_records'])}")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Report project-scope collisions blocking migration 031.",
    )
    parser.add_argument("--db", required=True, help="Path to the Voscus SQLite database")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="Emit machine-readable JSON instead of a report")
    parser.add_argument("--inventory", action="store_true",
                        help="List every Project with keys, grants and provenance "
                             "instead of reporting collisions")
    args = parser.parse_args(argv)

    try:
        conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        print(f"cannot open database {args.db!r}: {exc}", file=sys.stderr)
        return 2
    try:
        if args.inventory:
            projects = inventory_projects(conn)
        else:
            collisions = find_collisions(conn)
    except sqlite3.Error as exc:
        print(f"database error: {exc}", file=sys.stderr)
        return 2
    finally:
        conn.close()

    if args.inventory:
        # Always exit 0: an inventory reports, it does not gate. Only the
        # collision mode blocks a migration.
        if args.as_json:
            print(json.dumps({"projects": projects}, indent=2, sort_keys=True))
        else:
            print(_render_inventory(projects), end="")
        return 0

    if args.as_json:
        print(json.dumps({"collisions": collisions}, indent=2, sort_keys=True))
    else:
        print(_render(collisions), end="")
    return 1 if collisions else 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    sys.exit(main())
