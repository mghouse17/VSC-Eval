"""Migration 024 preserves GitHub rows while adding tenant scope."""

from __future__ import annotations

import shutil
from pathlib import Path

from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db


def test_migration_024_preserves_rows_and_adds_composite_scope(tmp_path):
    shipped = Path("src/voscus/db/migrations")
    through_023 = tmp_path / "through-023"
    only_024 = tmp_path / "only-024"
    through_023.mkdir()
    only_024.mkdir()
    for path in sorted(shipped.glob("*.sql")):
        if path.name <= "023_audit_recovery_access.sql":
            shutil.copy2(path, through_023 / path.name)
    shutil.copy2(
        shipped / "024_github_gateway_scope.sql",
        only_024 / "024_github_gateway_scope.sql",
    )
    conn = connect_db(str(tmp_path / "github-scope.db"))
    apply_migrations(conn, through_023)
    with conn:
        conn.execute(
            "INSERT INTO github_gateway_requests "
            "(idempotency_key, request_fingerprint, status, operation, repository) "
            "VALUES ('raw-key', 'fp', 'unknown', 'delete_branch', 'o/r')"
        )

    assert apply_migrations(conn, only_024) == ["024_github_gateway_scope"]
    row = conn.execute(
        "SELECT principal_id, project_id, idempotency_key, status, operation, "
        "repository FROM github_gateway_requests"
    ).fetchone()
    assert tuple(row) == (
        "__legacy__", "__default__", "raw-key", "unknown",
        "delete_branch", "o/r",
    )
    with conn:
        conn.execute(
            "INSERT INTO github_gateway_requests "
            "(principal_id, project_id, idempotency_key, request_fingerprint, "
            "status, operation, repository) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("agent-1", "__default__", "raw-key", "fp-2", "claimed",
             "delete_branch", "o/r"),
        )
    assert conn.execute(
        "SELECT COUNT(*) FROM github_gateway_requests WHERE idempotency_key='raw-key'"
    ).fetchone()[0] == 2
    conn.close()
