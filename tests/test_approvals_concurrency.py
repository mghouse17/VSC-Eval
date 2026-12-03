"""Concurrency tests: resolution is a single-winner compare-and-swap.

Real threads on separate connections to one file-backed DB (WAL + busy timeout) race to
resolve the same approval. Exactly one terminal outcome may ever be recorded.
"""

from __future__ import annotations

import threading
from pathlib import Path

from voscus.db.errors import ApprovalAlreadyResolvedError, ApprovalExpiredError
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from tests.approvals_support import seed, seed_at


def _tuned(db_path: str):
    conn = connect_db(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _seed_file_db(tmp_path: Path, *, ttl: int | None = None) -> tuple[str, str]:
    db_path = str(tmp_path / "voscus.db")
    conn = _tuned(db_path)
    initialize_db(conn)
    svc = DatabaseService(conn, approval_ttl_seconds=ttl)
    if ttl is None:
        eid = seed(svc, tmp_path)
    else:
        # Recorded already-overdue rather than seeded-then-rewritten: an
        # approval's creation time is immutable (migration 041), and it is
        # paired with expires_at, so the old idiom of pushing both into the past
        # is refused. An approval that was raised in 2000 is one recorded in 2000.
        eid = seed_at(
            svc, tmp_path,
            created_at="2000-01-01 00:00:00", expires_at="2000-01-01 00:05:00",
        )
        conn.commit()
    conn.close()
    return db_path, eid


def _race(db_path: str, eid: str, outcomes: list[str]) -> list[tuple[str, object]]:
    results: list[tuple[str, object]] = []
    lock = threading.Lock()
    barrier = threading.Barrier(len(outcomes))

    def worker(outcome: str) -> None:
        conn = _tuned(db_path)
        svc = DatabaseService(conn)
        barrier.wait()
        try:
            svc.resolve_approval(approval_id=eid, outcome=outcome, reason="race")
            record = ("ok", outcome)
        except ApprovalAlreadyResolvedError as exc:
            record = ("conflict", exc.status)
        except ApprovalExpiredError:
            record = ("expired", None)
        finally:
            conn.close()
        with lock:
            results.append(record)

    threads = [threading.Thread(target=worker, args=(o,)) for o in outcomes]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    return results


def _final_status(db_path: str, eid: str) -> str:
    conn = _tuned(db_path)
    try:
        return conn.execute(
            "SELECT status FROM escalations WHERE escalation_id=?", (eid,)
        ).fetchone()["status"]
    finally:
        conn.close()


def _event_count(db_path: str, eid: str, event_type: str) -> int:
    conn = _tuned(db_path)
    try:
        return conn.execute(
            "SELECT COUNT(*) c FROM audit_log WHERE escalation_id=? AND event_type=?",
            (eid, event_type),
        ).fetchone()["c"]
    finally:
        conn.close()


def test_concurrent_approve_reject_cancel_single_winner(tmp_path: Path):
    db_path, eid = _seed_file_db(tmp_path)
    results = _race(db_path, eid, ["approved", "approved", "rejected", "cancelled"])
    wins = [r for r in results if r[0] == "ok"]
    assert len(wins) == 1, results
    winner = wins[0][1]
    assert _final_status(db_path, eid) == winner
    assert _event_count(db_path, eid, "escalation_resolved") == 1
    # every loser observed the same terminal winner status
    assert all(r[1] == winner for r in results if r[0] == "conflict")


def test_concurrent_approves_single_winner(tmp_path: Path):
    db_path, eid = _seed_file_db(tmp_path)
    results = _race(db_path, eid, ["approved"] * 4)
    assert len([r for r in results if r[0] == "ok"]) == 1, results
    assert _final_status(db_path, eid) == "approved"
    assert _event_count(db_path, eid, "escalation_resolved") == 1


def test_approve_versus_expire_single_winner(tmp_path: Path):
    db_path, eid = _seed_file_db(tmp_path, ttl=300)  # past-due
    results = _race(db_path, eid, ["approved", "approved", "rejected"])
    # A past-due approval can never be resolved: the internal sweep expires it first.
    assert all(r[0] == "expired" for r in results), results
    assert _final_status(db_path, eid) == "expired"
    assert _event_count(db_path, eid, "approval_expired") == 1
    assert _event_count(db_path, eid, "escalation_resolved") == 0
