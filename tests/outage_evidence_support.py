"""Evidence primitives shared by the control-plane outage proof.

Extracted so the migration-backed regression can validate the SAME query set the
Docker acceptance test runs, without importing one test module from another.

The queries live here EXACTLY ONCE. ``durable_state_program()`` generates the
container program from them, so a query that runs cannot differ from a query
that was validated — which is how a snapshot naming a nonexistent column
survived undetected.
"""

from __future__ import annotations

import json

# Emitted by whatever mounts the tree. Returns {relative path: descriptor}.
#
# is_symlink() is tested BEFORE is_dir() because Path.is_dir() FOLLOWS links: a
# symlink pointing at a directory would otherwise be recorded as an ordinary
# directory, hiding both the link and its target. The mode comes from lstat()
# for the same reason — it must describe the entry, not what it points at.
MANIFEST_CODE = """
import hashlib, json, stat, sys
from pathlib import Path
root = Path(sys.argv[1])
manifest = {}
for entry in sorted(root.rglob("*")):
    key = entry.relative_to(root).as_posix()
    mode = oct(stat.S_IMODE(entry.lstat().st_mode))
    if entry.is_symlink():
        manifest[key] = "link:" + mode + ":" + str(entry.readlink())
    elif entry.is_dir():
        manifest[key] = "dir:" + mode
    elif entry.is_file():
        manifest[key] = (
            "file:" + mode + ":" + hashlib.sha256(entry.read_bytes()).hexdigest()
        )
    else:
        manifest[key] = "other:" + mode
print(json.dumps(manifest, sort_keys=True))
"""

# The canonical durable row-set. Deliberately NOT a file digest: SQLite WAL and
# checkpointing make physical equality unreliable, and row counts alone would
# miss a status flip. Volatile columns are excluded.
#
# THE ONLY definition of these queries. The container program is generated from
# this tuple, and tests/test_outage_snapshot_queries.py executes the same tuple
# against the real migrated schema — so a query that does not run cannot be the
# one that was validated.
DURABLE_QUERIES: tuple[tuple[str, str], ...] = (
    ("actions", "SELECT action_id, agent_id, action_type FROM actions ORDER BY action_id"),
    ("decisions",
     "SELECT decision_id, action_id, decision FROM decisions ORDER BY decision_id"),
    ("approvals",
     "SELECT escalation_id, decision_id, status, review_outcome, "
     "authorization_consumed_at IS NOT NULL AS consumed, authorization_execution_id "
     "FROM escalations ORDER BY escalation_id"),
    ("executions",
     "SELECT execution_id, action_id, decision_id, approval_id, status, "
     "retry_of_execution_id, attempt_number, result_summary, result_reference, "
     "failure_code, failure_summary, cancellation_reason, observed_effects_json "
     "FROM executions ORDER BY execution_id"),
    # operation_ledger has NO operation_id column; its identity is the composite
    # primary key. policy_outcome/approval_outcome record what was DECIDED — a
    # change there without a status change is drift an identity-only snapshot
    # would miss.
    ("ledger",
     "SELECT principal_id, project_id, operation, idempotency_key, status, "
     "policy_outcome, approval_outcome, action_id, decision_id, approval_id, "
     "execution_id, attempt_count FROM operation_ledger "
     "ORDER BY principal_id, project_id, operation, idempotency_key"),
    ("audit", "SELECT audit_id, event_type FROM audit_log ORDER BY rowid"),
    ("audit_head",
     "SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1"),
)

# NO exception handling around the queries. A snapshot that degrades on error
# records the SAME placeholder on both sides of the comparison, so the
# comparison passes and the invariant goes unproven — which is exactly how the
# broken ledger query survived. A failing query must fail the test.
#
# The database is COPIED before it is opened: the store runs in WAL mode, so
# committed state can live in -wal rather than the main file, and SQLite must
# write -shm even to read a WAL database. Opening in place on a read-only mount
# would fail outright or silently miss recent state.
DURABLE_STATE_TEMPLATE = """
import json, shutil, sqlite3, sys
from pathlib import Path
source = Path(sys.argv[1])
work = Path("/tmp/durable-snapshot")
work.mkdir(parents=True, exist_ok=True)
for suffix in ("", "-wal", "-shm"):
    candidate = Path(str(source) + suffix)
    if candidate.exists():
        shutil.copy2(candidate, work / candidate.name)
connection = sqlite3.connect(str(work / source.name))
connection.row_factory = sqlite3.Row
state = {}
for name, query in json.loads(__QUERIES__):
    state[name] = [dict(row) for row in connection.execute(query)]
connection.close()
print(json.dumps(state, sort_keys=True))
"""


def durable_state_program() -> str:
    """The program the container runs, generated FROM :data:`DURABLE_QUERIES`.

    Public so the non-Docker regression can parse and validate the exact text
    that executes, rather than a second copy that could drift away from it.
    """
    return DURABLE_STATE_TEMPLATE.replace("__QUERIES__", repr(json.dumps(DURABLE_QUERIES)))
