"""The GitHub crash-window matrix: 7 mutations x 4 crash windows = 28 cells.

Audit Gate 3 item 5 asks for tested, documented retry behaviour "for each failure
window", and checklist item 3.5 narrows that to GitHub. The guarded-mutation
matrix already covers filesystem, shell, and Git; the seven GitHub operations had
no matrix at all, and the four crash-window reason literals in
``github_gateway/service.py`` were asserted by no test.

Every cell drives the real application over a real socket with the real SDK, and
every fault is a real boundary:

* ``pre_dispatch_process_crash`` kills an actual OS process from inside a
  preflight GET, so no ``except``/``finally`` runs and the ledger lease is
  genuinely stranded rather than politely released;
* ``ambiguous_dispatch`` loses the provider response *after* the mutation landed;
* ``terminal_ledger_failure`` rejects only the final ``status='succeeded'``
  ledger write with a SQLite trigger, which fires after the execution completion
  and both success audits, so the rollback under test is real;
* ``lost_caller_response`` discards a committed 2xx before the caller sees it.

This module contains the 28 parametrized cells and nothing else, so the JUnit
report it produces can be validated against an exact required set. Negative
evidence, races, and drift guards live in
``tests/test_github_crash_window_contract.py``.

NOTE: this module must never grow a skip or xfail mark — the release manifest
treats the matrix as mandatory, and
``test_github_crash_window_contract.py`` enforces that with an AST check.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.release_evidence_manifest import (
    GITHUB_CRASH_OPERATIONS,
    GITHUB_CRASH_WINDOWS,
)
from tests.github_crash_matrix_support import (
    CASES,
    DEFAULT_PROJECT_SCOPE,
    ChildServer,
    OperationCase,
    ProviderStore,
    agent_client,
    assert_execution_linked,
    assert_key_recorded_only_as_digest,
    assert_linkage,
    assert_no_sensitive_material,
    assert_provider_mutations,
    assert_recovery_reads_are_get_only,
    build_recovery_verifier,
    counts,
    drop_terminal_ledger_trigger,
    evidence,
    execution_row,
    expire_lease,
    install_terminal_ledger_trigger,
    ledger_row,
    open_db,
    operator_client,
    seed_state,
    start_in_thread,
    terminal_ledger_trigger_installed,
)
from voscus.reconcile import Reconciler
from voscus_sdk.exceptions import VoscusApprovalPendingError, VoscusError

pytestmark = pytest.mark.integration

REASON_AMBIGUOUS = "github_transport_outcome_ambiguous"
REASON_TERMINAL = "github_terminal_reporting_failed"


# ---------------------------------------------------------------------------
# Shared cell helpers
# ---------------------------------------------------------------------------


def _approve(base_url: str, approval_id: str, key: str) -> None:
    with operator_client(base_url) as operator:
        operator.approvals.approve(
            approval_id, reason="crash matrix authorization",
            idempotency_key=f"{key}-approve",
        )


def _execute(base_url: str, case: OperationCase, key: str):
    with agent_client(base_url) as client:
        return client.github.execute(case.build(), idempotency_key=key)


def _reach_approval(base_url: str, case: OperationCase, key: str) -> None:
    """Drive an escalating operation to a persisted, approved decision.

    The first attempt's 409 releases its own ledger lease on the way out — that
    is what ``GitHubGateway.execute``'s outer handler does with every escaping
    exception, ``ApprovalPendingError`` included. Any crash proof therefore has
    to come later, during the resume, not from killing the idle server here.
    """
    with pytest.raises(VoscusApprovalPendingError) as pending:
        _execute(base_url, case, key)
    _approve(base_url, pending.value.approval_id, key)


def _reconcile(server_db: Path, provider_root: Path):
    """Run the scheduled sweep on a fresh caller-thread connection."""
    connection = open_db(server_db)
    try:
        reconciler = Reconciler(
            connection,
            evidence_verifier=build_recovery_verifier(provider_root),
            evidence_retry_interval_seconds=0,
        )
        return reconciler.run_once()
    finally:
        connection.close()


def _assert_recovery(
    server_db: Path, provider_root: Path, key: str, case: OperationCase,
    store: ProviderStore, *, reads_from: int, expect_correlation: bool,
) -> None:
    """Resolve the UNKNOWN row, or prove the sweep correctly refused to.

    Automatic resolution requires attribution, not agreement. Only a server-owned
    correlation supplies it, so five of the seven operations must end this window
    still UNKNOWN with their reason recorded -- and that refusal is as much a
    guarantee as a resolution is.
    """
    result = _reconcile(server_db, provider_root)
    assert result.errors == [], result.as_dict()
    if case.resolves_automatically:
        assert result.evidence_resolved == 1, result.as_dict()
        _assert_automatically_resolved(
            server_db, key, case, store, reads_from=reads_from,
            expect_correlation=expect_correlation,
        )
    else:
        assert result.evidence_scanned == 1, result.as_dict()
        assert result.evidence_resolved == 0, result.as_dict()
        assert result.evidence_inconclusive == 1, result.as_dict()
        _assert_attribution_refused(
            server_db, key, case, store, reads_from=reads_from,
        )


def _assert_attribution_refused(
    db_path: Path, key: str, case: OperationCase, store: ProviderStore, *,
    reads_from: int,
) -> None:
    """Both records stay UNKNOWN, and the audit says why in its own words."""
    assert_recovery_reads_are_get_only(store, since=reads_from)
    connection = open_db(db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "unknown", dict(row)
        assert row["safe_result_json"] is None, dict(row)
        execution = execution_row(connection, row["execution_id"])
        assert execution["status"] == "unknown", dict(execution)
        # The backoff stamp is what stops the sweep from re-reading the provider
        # on every pass for something it will never resolve.
        assert execution["last_reconciliation_attempt_at"], dict(execution)
        attempt = connection.execute(
            "SELECT metadata_json FROM audit_log "
            "WHERE event_type = 'execution_reconciliation_attempted' "
            "ORDER BY rowid DESC LIMIT 1",
        ).fetchone()
        assert attempt is not None, "the refused attempt must be audited"
        recorded = json.loads(attempt["metadata_json"])["reconciliation_evidence"]
        # Why it was refused, in the audit's own words: "we read the state and
        # cannot attribute it" is a different situation from "the provider did
        # not answer", and monitoring must be able to tell them apart.
        assert recorded["verification"] == "insufficient_attribution", recorded
        assert recorded["attribution"] == case.attribution, recorded
        assert recorded["verified_by"] == "github-read-verifier-v1", recorded
    finally:
        connection.close()


def _assert_unknown_quarantine(
    db_path: Path, key: str, case: OperationCase, reason: str, *,
    expect_correlation: bool,
) -> None:
    """Both records UNKNOWN, with the window's own reason literal recorded.

    The reason is asserted here and not later because a successful reconciliation
    overwrites ``external_state_evidence_json`` with the verified descriptor —
    afterwards there is no ``github_*`` reason left to assert.
    """
    connection = open_db(db_path)
    try:
        row = ledger_row(connection, key)
        assert row is not None and row["status"] == "unknown", dict(row or {})
        assert evidence(row).get("reason") == reason, evidence(row)
        assert row["safe_result_json"] is None, dict(row)
        execution = execution_row(connection, row["execution_id"])
        assert execution is not None and execution["status"] == "unknown", dict(execution)
        assert_linkage(
            row, case, project_id=DEFAULT_PROJECT_SCOPE,
            expect_correlation=expect_correlation,
        )
        assert_execution_linked(connection, row, case)
    finally:
        connection.close()


def _assert_automatically_resolved(
    db_path: Path, key: str, case: OperationCase, store: ProviderStore, *,
    reads_from: int, expect_correlation: bool,
) -> None:
    """One conclusive, GET-only, automatic resolution of both records."""
    assert_recovery_reads_are_get_only(store, since=reads_from)
    connection = open_db(db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "succeeded", dict(row)
        resolved = evidence(row)
        assert resolved["reconciliation_mode"] == "automatic", resolved
        assert resolved["verified_by"] == "github-read-verifier-v1", resolved
        assert resolved["source"] == "github_api", resolved
        expected_reference = (
            f"github:octocat/hello-world:"
            f"{case.operation.removeprefix('github.')}:"
            f"{case.reference_suffix(store.load())}"
        )
        assert resolved["reference"] == expected_reference, resolved
        # Recovery attests the outcome; it never fabricates the provider
        # response the caller lost.
        assert row["safe_result_json"] is None, dict(row)
        execution = execution_row(connection, row["execution_id"])
        assert execution["status"] == "succeeded", dict(execution)
        assert_linkage(
            row, case, project_id=DEFAULT_PROJECT_SCOPE,
            expect_correlation=expect_correlation,
        )
        audit = connection.execute(
            "SELECT actor_type, actor_id FROM audit_log "
            "WHERE event_type = 'operation_ledger_responded'",
        ).fetchall()
        assert [(item["actor_type"], item["actor_id"]) for item in audit] == [
            ("system", "voscus-reconciler")
        ], audit
    finally:
        connection.close()


def _assert_replay_does_not_redispatch(
    base_url: str, case: OperationCase, key: str, store: ProviderStore,
) -> None:
    """A replay of an UNKNOWN operation is refused, never re-forwarded."""
    with agent_client(base_url) as client:
        try:
            replay = client.github.execute(case.build(), idempotency_key=key)
            assert replay.forwarded is False, replay
            assert replay.not_forwarded_reason == "request_unknown", replay
        except VoscusError:
            # A typed refusal is equally acceptable; a second mutation is not.
            pass
    assert_provider_mutations(store, case, 1)


# ---------------------------------------------------------------------------
# Window runners
# ---------------------------------------------------------------------------


def _run_pre_dispatch_process_crash(tmp_path: Path, case: OperationCase, key: str) -> None:
    """Kill the server before dispatch; prove nothing ran and one thing runs."""
    child = ChildServer(tmp_path)
    store = ProviderStore(child.provider_root)
    store.seed(seed_state(case.operation))
    child.start()
    try:
        if case.decision == "ESCALATE":
            _reach_approval(child.base_url, case, key)
        # Arm only now: the crash must land in the preflight GET of the request
        # that OWNS the ledger claim, which for an escalating operation is the
        # resume, not the first attempt.
        store.update(crash_armed=True)
        with pytest.raises(VoscusError):
            _execute(child.base_url, case, key)
        assert child.wait_for_death(timeout=60) != 0, "server did not actually die"
    finally:
        child.stop()

    # The mutation provably did not run, and the dead owner's lease is stranded.
    assert_provider_mutations(store, case, 0)
    connection = open_db(child.db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] in {"claimed", "awaiting_approval"}, dict(row)
        assert row["execution_id"] is None, dict(row)
        assert row["lease_owner"], "a killed owner must not have released its lease"
        assert row["lease_expires_at"], "a killed owner must not have cleared its expiry"
        fencing_before = row["fencing_token"]
        governance_before = counts(connection)
    finally:
        connection.close()

    # Safe resumption is allowed only once the stranded lease has aged out.
    expire_lease(child.db_path, key)
    try:
        child.start()
        result = _execute(child.base_url, case, key)
        assert result.forwarded is True, result
        assert result.execution_status == "succeeded", result
    finally:
        child.stop()

    assert_provider_mutations(store, case, 1)
    case.assert_effect(store.load())
    connection = open_db(child.db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "succeeded", dict(row)
        assert row["fencing_token"] > fencing_before, dict(row)
        assert_linkage(
            row, case, project_id=DEFAULT_PROJECT_SCOPE, expect_correlation=True,
        )
        assert_execution_linked(connection, row, case)
        after = counts(connection)
        # The resume reuses the original governance rows; only the execution
        # the crash never created is added.
        assert after["actions"] == max(governance_before["actions"], 1)
        assert after["decisions"] == max(governance_before["decisions"], 1)
        assert after["escalations"] == (1 if case.decision == "ESCALATE" else 0)
        assert after["executions"] == 1, after
        assert_no_sensitive_material(connection, key)
    finally:
        connection.close()


def _run_ambiguous_dispatch(tmp_path: Path, case: OperationCase, key: str) -> None:
    """Lose the provider response after the mutation landed."""
    server = start_in_thread(tmp_path)
    store = server.store
    store.seed(seed_state(case.operation))
    try:
        if case.decision == "ESCALATE":
            _reach_approval(server.base_url, case, key)
        store.update(lose_response=True)
        with pytest.raises(VoscusError):
            _execute(server.base_url, case, key)
        store.update(lose_response=False)

        assert_provider_mutations(store, case, 1)
        _assert_unknown_quarantine(
            server.db_path, key, case, REASON_AMBIGUOUS,
            expect_correlation=case.correlation_after_ambiguous,
        )
        _assert_replay_does_not_redispatch(server.base_url, case, key, store)
        reads_from = len(store.calls())
    finally:
        server.shutdown()

    _assert_recovery(
        server.db_path, server.provider_root, key, case, store,
        reads_from=reads_from,
        expect_correlation=case.correlation_after_ambiguous,
    )
    assert_provider_mutations(store, case, 1)
    case.assert_effect(store.load())
    connection = open_db(server.db_path)
    try:
        assert_no_sensitive_material(connection, key)
        assert_key_recorded_only_as_digest(
            connection, key, resolved=case.resolves_automatically,
        )
    finally:
        connection.close()


def _run_terminal_ledger_failure(tmp_path: Path, case: OperationCase, key: str) -> None:
    """Fail the very last ledger write, after the execution completed."""
    server = start_in_thread(tmp_path)
    store = server.store
    store.seed(seed_state(case.operation))
    try:
        if case.decision == "ESCALATE":
            _reach_approval(server.base_url, case, key)
        install_terminal_ledger_trigger(server.db_path)
        try:
            with pytest.raises(VoscusError):
                _execute(server.base_url, case, key)
        finally:
            drop_terminal_ledger_trigger(server.db_path)

        assert_provider_mutations(store, case, 1)
        _assert_unknown_quarantine(
            server.db_path, key, case, REASON_TERMINAL, expect_correlation=True,
        )
        connection = open_db(server.db_path)
        try:
            # The partial terminal state was rolled back atomically: neither
            # success audit survived the failed ledger finalization.
            for event in ("github_gateway_forwarded", "github_gateway_succeeded"):
                assert connection.execute(
                    "SELECT COUNT(*) FROM audit_log WHERE event_type = ?", (event,),
                ).fetchone()[0] == 0, event
        finally:
            connection.close()
        _assert_replay_does_not_redispatch(server.base_url, case, key, store)
        reads_from = len(store.calls())
    finally:
        server.shutdown()

    # The injected database fault must be gone before recovery runs, or a
    # "still UNKNOWN" result would prove nothing about the evidence path.
    assert not terminal_ledger_trigger_installed(server.db_path)
    _assert_recovery(
        server.db_path, server.provider_root, key, case, store,
        reads_from=reads_from, expect_correlation=True,
    )
    assert_provider_mutations(store, case, 1)
    case.assert_effect(store.load())
    connection = open_db(server.db_path)
    try:
        assert_no_sensitive_material(connection, key)
        assert_key_recorded_only_as_digest(
            connection, key, resolved=case.resolves_automatically,
        )
    finally:
        connection.close()


def _run_lost_caller_response(tmp_path: Path, case: OperationCase, key: str) -> None:
    """Commit the terminal result, then lose the caller's response."""
    server = start_in_thread(tmp_path, lose_terminal_response=True)
    store = server.store
    store.seed(seed_state(case.operation))
    try:
        if case.decision == "ESCALATE":
            _reach_approval(server.base_url, case, key)
        with pytest.raises(VoscusError):
            _execute(server.base_url, case, key)

        assert_provider_mutations(store, case, 1)
        connection = open_db(server.db_path)
        try:
            row = ledger_row(connection, key)
            assert row["status"] == "succeeded", dict(row)
            assert row["safe_result_json"], "the terminal result must be durable"
            execution = execution_row(connection, row["execution_id"])
            assert execution["status"] == "succeeded", dict(execution)
            before = counts(connection)
            durable_execution_id = row["execution_id"]
        finally:
            connection.close()

        # The caller replays and reads back the durable terminal result. The
        # gateway returns the stored envelope verbatim -- including its original
        # forwarded flag and request id -- because that operation genuinely was
        # forwarded once; what must not happen is a second execution.
        replay = _execute(server.base_url, case, key)
        assert replay.execution_id == durable_execution_id, replay
        assert replay.execution_status == "succeeded", replay
    finally:
        server.shutdown()

    assert_provider_mutations(store, case, 1)
    case.assert_effect(store.load())
    connection = open_db(server.db_path)
    try:
        row = ledger_row(connection, key)
        assert_linkage(
            row, case, project_id=DEFAULT_PROJECT_SCOPE, expect_correlation=True,
        )
        assert_execution_linked(connection, row, case)
        # No new execution, approval, or governance row was created by replay.
        assert counts(connection) == before
        assert_no_sensitive_material(connection, key)
    finally:
        connection.close()


_RUNNERS = {
    "pre_dispatch_process_crash": _run_pre_dispatch_process_crash,
    "ambiguous_dispatch": _run_ambiguous_dispatch,
    "terminal_ledger_failure": _run_terminal_ledger_failure,
    "lost_caller_response": _run_lost_caller_response,
}

if set(_RUNNERS) != set(GITHUB_CRASH_WINDOWS):
    raise AssertionError("every crash window needs exactly one runner")


@pytest.mark.parametrize("operation", GITHUB_CRASH_OPERATIONS)
@pytest.mark.parametrize("window", GITHUB_CRASH_WINDOWS)
def test_github_crash_window_preserves_exactly_once_effect(
    tmp_path: Path, window: str, operation: str,
) -> None:
    """Exercise one cell of the GitHub operation x crash-window matrix."""
    _RUNNERS[window](tmp_path, CASES[operation], f"crash-matrix:{window}:{operation}")
