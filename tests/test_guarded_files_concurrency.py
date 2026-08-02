"""Concurrency: exactly one execution under contention (R36, R37).

Two arbiters, tested separately: the process-local capability registry (a
capability is claimed once) and — since audit Gate 1 — the persisted approval,
which is what actually decides across connections and processes.
"""

from __future__ import annotations

import threading
from pathlib import Path

from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files import (
    CapabilityRegistry,
    GuardedFilesystem,
    GuardedFilesystemConfig,
)
from voscus.guarded_files.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationRequiredError,
)
from voscus.guarded_files.git_inspector import GitInspector
from tests.approval_flow_support import escalate_and_approve
from tests.guarded_files_support import AGENT, not_a_repo_runner


def _issue(registry: CapabilityRegistry):
    return registry.issue_engine(
        request_fingerprint="r", assessment_fingerprint="a",
        action_id="act", decision_id="dec", decision="WARN",
        policy_version="v", policy_digest="d", approval_reference=None,
        ttl_seconds=300, warnings=(),
    )


def test_registry_claim_is_exclusive_under_contention():
    registry = CapabilityRegistry()
    cap = _issue(registry)
    n = 16
    barrier = threading.Barrier(n)
    wins: list[int] = []
    losses: list[type] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            registry.claim(cap)
            with lock:
                wins.append(1)
        except AuthorizationAlreadyUsedError as exc:
            with lock:
                losses.append(type(exc))

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sum(wins) == 1
    assert len(losses) == n - 1


def test_concurrent_approval_consumption_allows_exactly_one_execution(tmp_path: Path):
    """One approval, two racing resumes, exactly one execution.

    Single-use no longer depends on a process-local capability object being
    shared: each thread gets its own registry and its own connection, and the
    arbiter is the compare-and-swap that stamps the escalation row consumed
    inside the same transaction as the execution claim.
    """
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "target.txt").write_text("payload")
    db_path = tmp_path / "voscus.db"

    config = GuardedFilesystemConfig.for_workspace(str(workspace))
    inspector = GitInspector(not_a_repo_runner)

    # Escalate once on a main connection, then approve the PERSISTED record.
    main_conn = connect_db(str(db_path))
    initialize_db(main_conn)
    gfs_main = GuardedFilesystem(main_conn, config=config, git_inspector=inspector)
    approval_id = escalate_and_approve(
        main_conn,
        lambda: gfs_main.delete("target.txt", actor=AGENT, operation_key="legacy-test-operation"),
        AuthorizationRequiredError,
    )
    main_conn.commit()
    main_conn.close()

    barrier = threading.Barrier(2)
    results: dict[str, object] = {}
    lock = threading.Lock()

    def worker(name: str) -> None:
        # Each thread owns its own connection to the SHARED file database.
        conn = connect_db(str(db_path))
        gfs = GuardedFilesystem(conn, config=config, git_inspector=inspector)
        barrier.wait()
        try:
            gfs.delete("target.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=approval_id)
            with lock:
                results[name] = "success"
        except Exception as exc:  # noqa: BLE001
            with lock:
                results[name] = type(exc).__name__
        finally:
            conn.commit()
            conn.close()

    threads = [threading.Thread(target=worker, args=(f"t{i}",)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    outcomes = sorted(results.values(), key=str)
    # The loser's error depends on how far it got before the winner committed
    # (approval already consumed, state moved under it, or the target already
    # gone). What is invariant — and what this test is for — is that it did not
    # execute.
    # The loser either observes a live owner or replays the winner's terminal
    # envelope. Both public calls may therefore return success, but only one
    # execution and one connector dispatch may exist.
    assert outcomes.count("success") in {1, 2}, outcomes

    # Assert on a FRESH verification connection over the authoritative DB.
    verify = connect_db(str(db_path))
    try:
        started = verify.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type='guarded_fs_execution_started'"
        ).fetchone()[0]
        terminal = verify.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type IN "
            "('guarded_fs_executed','guarded_fs_failed')"
        ).fetchone()[0]
    finally:
        verify.close()
    assert started == 1  # exactly one execution began
    assert terminal == 1  # exactly one terminal event

    # Exactly one target-state transition and one quarantine op-dir.
    assert not (workspace / "target.txt").exists()
    quarantine_dirs = list((workspace / ".voscus" / "quarantine").iterdir())
    assert len(quarantine_dirs) == 1
    assert (quarantine_dirs[0] / "payload").read_text() == "payload"
