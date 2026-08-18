"""The outage proof's durable snapshot must actually be able to observe state.

This suite exists because it did not. The snapshot's operation-ledger query
named `operation_id`, a column that appears in no migration; the query therefore
raised on every call, the error was swallowed, and the constant `"absent"` was
recorded — so baseline and post-recovery compared `"absent" == "absent"` and the
ledger half of the zero-effect claim was never tested at all.

Two regressions, in order of durability:

1. **Every query runs against the real migrated schema.** This validates
   meaning, not syntax, and would have caught the broken query outright without
   a Docker daemon.
2. **The generated container program contains no error swallow.** Parsed from
   ``durable_state_program()`` itself — parsing the enclosing test module would
   see the program only as a string literal and prove nothing.

Neither requires Docker, so both run in the ordinary suite.
"""

from __future__ import annotations

import ast
import sqlite3

import pytest

from tests.outage_evidence_support import DURABLE_QUERIES, durable_state_program
from voscus.db.store import connect_db, initialize_db


@pytest.fixture(name="migrated")
def migrated_fixture():
    """A real, fully migrated database — the schema the snapshot will meet."""
    connection = connect_db(":memory:")
    initialize_db(connection)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def test_the_snapshot_defines_the_tables_the_proof_depends_on():
    """A silently dropped table would quietly shrink what the proof covers."""
    assert {name for name, _query in DURABLE_QUERIES} == {
        "actions", "decisions", "approvals", "executions", "ledger", "audit",
        "audit_head",
    }


@pytest.mark.parametrize(
    "name,query", DURABLE_QUERIES, ids=[name for name, _ in DURABLE_QUERIES]
)
def test_every_snapshot_query_is_valid_against_the_shipped_schema(
    migrated, name, query
):
    """Executes, rather than merely parses — a missing column only fails here.

    `SELECT operation_id FROM operation_ledger` is syntactically perfect and
    semantically empty; only running it against the real schema exposes that.
    """
    rows = [dict(row) for row in migrated.execute(query)]
    assert rows == [], f"{name}: a freshly migrated database should be empty"


def test_snapshot_queries_select_the_execution_result_fields():
    """Identity and status alone would miss an outcome being written."""
    executions = dict(DURABLE_QUERIES)["executions"]
    for column in (
        "result_summary", "result_reference", "failure_code", "failure_summary",
        "cancellation_reason", "observed_effects_json",
    ):
        assert column in executions, f"executions snapshot omits {column}"


def test_ledger_query_uses_the_real_composite_identity_and_outcomes():
    """The defect this suite exists for, pinned by name."""
    ledger = dict(DURABLE_QUERIES)["ledger"]
    assert "operation_id" not in ledger, (
        "operation_ledger has no operation_id column; selecting it raises, and a "
        "swallowed error makes the whole ledger comparison vacuous"
    )
    for column in (
        "principal_id", "project_id", "operation", "idempotency_key",
        "policy_outcome", "approval_outcome",
    ):
        assert column in ledger, f"ledger snapshot omits {column}"


def test_the_generated_program_swallows_no_snapshot_error():
    """Parse the program that RUNS, not the module that quotes it.

    An `except sqlite3.Error` inside a string literal is invisible to an AST
    walk over the enclosing module, so that check would pass while the swallow
    remained.
    """
    tree = ast.parse(durable_state_program())
    handlers = [node for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)]
    assert handlers == [], (
        "the durable snapshot must not catch anything: a degraded snapshot "
        "records the same placeholder on both sides and the comparison passes"
    )
    assert "absent" not in durable_state_program()
    assert "unavailable" not in durable_state_program()


def test_the_generated_program_carries_exactly_the_defined_queries():
    """Generation, not duplication — otherwise the validated set is not the run set."""
    program = durable_state_program()
    for name, query in DURABLE_QUERIES:
        assert name in program
        # json.dumps escapes nothing in these plain-ASCII queries, so the SQL
        # appears verbatim; a hand-maintained second copy would not match.
        assert query in program
    ast.parse(program)


def test_the_generated_program_copies_the_wal_before_reading():
    """A WAL database cannot be read in place from a read-only mount.

    SQLite must write -shm even to read, and committed state can live in -wal
    rather than the main file — so opening in place would fail outright or
    silently miss recent state.
    """
    program = durable_state_program()
    assert "-wal" in program and "-shm" in program
    assert "shutil.copy2" in program
