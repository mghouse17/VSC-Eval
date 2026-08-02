"""GitHub gateway lease takeover and stale-owner fencing."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

import pytest

from voscus.db.store import connect_db, initialize_db
from voscus.github_gateway import idempotency

NOW = datetime(2026, 8, 1, 12, 0, tzinfo=timezone.utc)
IDENTITY = idempotency.LedgerIdentity("agent-1", "__default__", "key")


def _claim(conn, owner, *, now=NOW):
    return idempotency.claim(
        conn, identity=IDENTITY, request_fingerprint="fp",
        operation="delete_branch", repository="octocat/hello-world",
        lease_owner=owner, now=now,
    )


def test_expired_pre_dispatch_lease_is_taken_over_and_old_owner_is_fenced(tmp_path):
    conn = connect_db(str(tmp_path / "leases.db"))
    initialize_db(conn)
    first = _claim(conn, "owner-a")
    idempotency.update(
        conn, IDENTITY, status="awaiting_approval",
        expected_fencing_token=first.row.fencing_token,
    )

    replacement = _claim(conn, "owner-b", now=NOW + timedelta(seconds=301))
    assert replacement.owned is True
    assert replacement.resumed is True
    assert replacement.row.fencing_token == first.row.fencing_token + 1

    with pytest.raises(RuntimeError, match="stale"):
        idempotency.update(
            conn, IDENTITY, status="failed",
            expected_fencing_token=first.row.fencing_token,
        )
    conn.close()


def test_executing_work_is_never_taken_over_or_redispatched(tmp_path):
    conn = connect_db(str(tmp_path / "executing.db"))
    initialize_db(conn)
    first = _claim(conn, "owner-a")
    idempotency.update(
        conn, IDENTITY, status="executing",
        expected_fencing_token=first.row.fencing_token,
    )
    idempotency.release(
        conn, IDENTITY, expected_fencing_token=first.row.fencing_token,
    )

    replacement = _claim(conn, "owner-b", now=NOW + timedelta(hours=1))
    assert replacement.owned is False
    assert replacement.row.status == "executing"
    conn.close()


def test_concurrent_replacements_have_exactly_one_owner(tmp_path):
    db_path = str(tmp_path / "race.db")
    setup = connect_db(db_path)
    initialize_db(setup)
    first = _claim(setup, "owner-a")
    idempotency.release(
        setup, IDENTITY, expected_fencing_token=first.row.fencing_token,
    )
    setup.close()

    barrier = threading.Barrier(2)
    outcomes: list[bool] = []

    def compete(owner: str) -> None:
        conn = connect_db(db_path)
        barrier.wait()
        outcomes.append(_claim(conn, owner).owned)
        conn.close()

    threads = [threading.Thread(target=compete, args=(owner,))
               for owner in ("owner-b", "owner-c")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 1
