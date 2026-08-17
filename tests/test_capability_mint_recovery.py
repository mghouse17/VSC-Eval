"""The post-commit capability-mint window (audit Gate 1 item 3).

Consumption and the execution claim commit together, but the capability is a
process-local object minted AFTER that commit. A crash in between leaves a spent
approval and an authorized execution with no capability — and because
consumption is single-use, the CAS then refuses every retry. The operation is
permanently stuck with its authority already spent.

A capability cannot be made durable alongside the consumption (it would be a
bearer token at rest), so the fix is idempotent re-minting, gated on the
execution never having started.

These tests simulate the crash by doing exactly what the runtime does up to the
commit and then stopping — no capability is minted — and then asserting that a
retry recovers, and that recovery is refused the moment dispatch may have
occurred.
"""

from __future__ import annotations

import sqlite3

import pytest

from tests.approval_flow_support import APPROVER_ID, approve
from tests.linkage_support import persist_action_and_decision
from voscus.approvals.authorization import (
    ApprovalBindingMismatchError,
    ApprovalCapabilityUnrecoverableError,
    ApprovalPolicyMismatchError,
    consume_approval_for_execution,
    recover_consumed_approval,
    supersede_approval,
)
from voscus.db.errors import ExecutionAttemptConflictError
from voscus.db.execution_service import ExecutionService
from voscus.db.store import connect_db, create_escalation, initialize_db
from voscus.db.txn import owned_transaction
from voscus.retry_policy import retry_policy_from_config

_POLICY = "2026.06.09"
_CAP_ID = "cap_crash_window"


@pytest.fixture(name="conn")
def _conn(tmp_path):
    connection = connect_db(str(tmp_path / "mint.db"))
    initialize_db(connection)
    yield connection
    connection.close()


def _approved(conn: sqlite3.Connection) -> tuple[str, str, str]:
    action_id, decision_id = persist_action_and_decision(conn, decision="ESCALATE")
    with conn:
        approval_id = create_escalation(
            conn, decision_id, role="admin", urgency="medium",
            policy_version=_POLICY,
        )
    approve(conn, approval_id)
    return action_id, decision_id, approval_id


def _crash_after_commit(conn, action_id, decision_id, approval_id) -> str:
    """Do what the runtime does, and stop before minting the capability.

    This IS the crash window: everything durable has committed, and the
    in-memory capability that would have been created next does not exist.
    """
    service = ExecutionService(conn)
    with owned_transaction(conn):
        execution = service.create_execution_checked(
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            executor_type="test", executor_id="test", request_id="req_crash",
            idempotency_key="idem-capability-crash",
        ).execution
        service.authorize_execution(execution.execution_id, actor=APPROVER_ID,
                                    request_id="req_crash")
        consume_approval_for_execution(
            conn, approval_id=approval_id, decision_id=decision_id,
            action_id=action_id, capability_id=_CAP_ID,
            execution_id=execution.execution_id,
            active_policy_version=_POLICY,
        )
    return execution.execution_id


def _recover(conn, action_id, decision_id, approval_id, *, policy=_POLICY):
    return recover_consumed_approval(
        conn, approval_id=approval_id, decision_id=decision_id,
        action_id=action_id, active_policy_version=policy,
    )


# ---------------------------------------------------------------------------
# The window is real, and closed
# ---------------------------------------------------------------------------


def test_parallel_root_is_refused_before_approval_can_be_re_spent(conn):
    """A different key cannot create a second root under the same Decision."""
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)

    service = ExecutionService(conn)
    with pytest.raises(ExecutionAttemptConflictError):
        with owned_transaction(conn):
            execution = service.create_execution_checked(
                action_id=action_id, decision_id=decision_id,
                approval_id=approval_id, executor_type="test", executor_id="test",
                request_id="req_retry", idempotency_key="idem-capability-retry",
            ).execution
            service.authorize_execution(execution.execution_id,
                                        actor=APPROVER_ID, request_id="req_retry")
            consume_approval_for_execution(
                conn, approval_id=approval_id, decision_id=decision_id,
                action_id=action_id, capability_id="cap_second",
                execution_id=execution.execution_id,
                active_policy_version=_POLICY,
            )


def test_recovery_reissues_the_token_after_a_crash(conn):
    action_id, decision_id, approval_id = _approved(conn)
    execution_id = _crash_after_commit(conn, action_id, decision_id, approval_id)

    recovered = _recover(conn, action_id, decision_id, approval_id)
    assert recovered is not None, "a spent approval with an unstarted execution must recover"
    consumed, recovered_execution_id = recovered
    assert recovered_execution_id == execution_id
    assert consumed.approval_id == approval_id
    assert consumed.reviewer == APPROVER_ID


def test_recovery_reuses_the_original_capability_id(conn):
    """The escalation row, execution metadata and capability must agree."""
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)

    consumed, _ = _recover(conn, action_id, decision_id, approval_id)
    assert consumed.capability_id == _CAP_ID
    stored = conn.execute(
        "SELECT authorization_capability_id FROM escalations WHERE escalation_id = ?",
        (approval_id,),
    ).fetchone()[0]
    assert consumed.capability_id == stored


def test_recovery_creates_no_second_execution(conn):
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    _recover(conn, action_id, decision_id, approval_id)
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1


def test_recovery_is_idempotent(conn):
    """Repeated recovery must keep returning the same token, not diverge."""
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)

    first, first_execution = _recover(conn, action_id, decision_id, approval_id)
    second, second_execution = _recover(conn, action_id, decision_id, approval_id)
    assert first.capability_id == second.capability_id
    assert first_execution == second_execution
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1


def test_unconsumed_approval_returns_none_so_the_caller_claims_normally(conn):
    action_id, decision_id, approval_id = _approved(conn)
    assert _recover(conn, action_id, decision_id, approval_id) is None


# ---------------------------------------------------------------------------
# Recovery must refuse once dispatch may have happened
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "advance",
    ["start", "complete", "fail"],
    ids=["executing", "succeeded", "failed"],
)
def test_recovery_refused_once_the_execution_left_authorized(conn, advance):
    """The safety condition. Past `authorized` a side effect may already exist.

    Re-issuing a capability then could produce a SECOND one, which is the exact
    duplicate this subsystem exists to prevent.
    """
    action_id, decision_id, approval_id = _approved(conn)
    execution_id = _crash_after_commit(conn, action_id, decision_id, approval_id)

    service = ExecutionService(conn)
    service.start_execution(execution_id, actor=APPROVER_ID, request_id="req_go")
    if advance == "complete":
        service.complete_execution(execution_id, result_summary="done",
                                   actor=APPROVER_ID, request_id="req_go")
    elif advance == "fail":
        service.fail_execution(execution_id, failure_code="boom",
                               failure_summary="boom", actor=APPROVER_ID,
                               request_id="req_go")

    with pytest.raises(ApprovalCapabilityUnrecoverableError, match="may already have"):
        _recover(conn, action_id, decision_id, approval_id)


def test_a_consumed_approval_cannot_also_be_superseded(conn):
    """The schema, not the code, is what makes this state unreachable.

    Migration 018 carries
    ``CHECK (authorization_consumed_at IS NULL OR authorization_superseded_at IS NULL)``.
    I first wrote this test expecting to force the state and watch recovery
    refuse it — the CHECK rejected the UPDATE instead, which is the stronger
    guarantee. ``recover_consumed_approval`` still checks for superseded as
    defence in depth should that constraint ever be relaxed; this test records
    why that branch is currently unreachable rather than leaving it looking like
    dead code.
    """
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                "UPDATE escalations SET "
                "authorization_superseded_at = '2026-01-01 00:00:00', "
                "authorization_superseded_reason = 'revoked' "
                "WHERE escalation_id = ?",
                (approval_id,),
            )
    # Still recoverable: the invalid supersede did not take effect.
    assert _recover(conn, action_id, decision_id, approval_id) is not None


def test_recovery_refuses_a_changed_policy(conn):
    """Recovery re-issues authority, so it applies the same policy binding."""
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    with pytest.raises(ApprovalPolicyMismatchError, match="policy changed"):
        _recover(conn, action_id, decision_id, approval_id, policy="2099.01.01")


def test_recovery_refuses_an_absent_active_policy(conn):
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    with pytest.raises(ApprovalPolicyMismatchError):
        _recover(conn, action_id, decision_id, approval_id, policy="")


def test_recovery_refuses_a_different_decision(conn):
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    other_action, other_decision = persist_action_and_decision(conn)
    with pytest.raises(ApprovalBindingMismatchError):
        recover_consumed_approval(
            conn, approval_id=approval_id, decision_id=other_decision,
            action_id=other_action, active_policy_version=_POLICY,
        )


def test_recovery_refuses_when_the_execution_vanished(conn):
    action_id, decision_id, approval_id = _approved(conn)
    execution_id = _crash_after_commit(conn, action_id, decision_id, approval_id)
    with conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("DELETE FROM executions WHERE execution_id = ?", (execution_id,))
    conn.execute("PRAGMA foreign_keys = ON")
    with pytest.raises(ApprovalCapabilityUnrecoverableError, match="does not exist"):
        _recover(conn, action_id, decision_id, approval_id)


def test_supersede_leaves_a_consumed_approval_alone(conn):
    """Spending is history; supersede must not rewrite it."""
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    assert supersede_approval(conn, approval_id=approval_id, reason="late") is False


# ---------------------------------------------------------------------------
# Action binding fails closed on a dangling decision
# ---------------------------------------------------------------------------


def _dangle_the_decision(conn: sqlite3.Connection, decision_id: str) -> None:
    """Make the escalation reference a decision that no longer exists.

    Reachable without any code defect: SQLite enforces foreign keys per
    connection and the pragma defaults to OFF, so anything reaching this
    database outside ``connect_db`` can leave the row dangling.
    """
    conn.execute("PRAGMA foreign_keys = OFF")
    with conn:
        conn.execute("DELETE FROM decisions WHERE decision_id = ?", (decision_id,))
    conn.execute("PRAGMA foreign_keys = ON")


def test_consumption_refuses_when_the_decision_does_not_resolve(conn):
    """A missing action binding must refuse, not waive the check.

    Without the fix the guard read ``if decision_action_id is not None and
    ... != action_id``, so a NULL skipped action binding altogether and ANY
    action could be executed under this approval.

    Consumption is called directly here. Going through ``ExecutionService``
    first would fail the executions foreign key on the deleted decision — a
    genuine second line of defence, but it would short-circuit this test before
    it reached the check under test. Refusal must not depend on that: the
    approval layer verifies binding before its CAS, so it never reaches the
    foreign key either way.
    """
    action_id, decision_id, approval_id = _approved(conn)
    _dangle_the_decision(conn, decision_id)

    # Refused even for the ORIGINAL action id: the binding cannot be verified,
    # and unverifiable is not the same as satisfied.
    with pytest.raises(ApprovalBindingMismatchError, match="does not resolve"):
        with owned_transaction(conn):
            consume_approval_for_execution(
                conn, approval_id=approval_id, decision_id=decision_id,
                action_id=action_id, capability_id="cap_dangle",
                execution_id="exec_nope", active_policy_version=_POLICY,
            )
    # And nothing was spent.
    spent = conn.execute(
        "SELECT authorization_consumed_at FROM escalations WHERE escalation_id = ?",
        (approval_id,),
    ).fetchone()[0]
    assert spent is None


def test_consumption_refuses_an_unrelated_action_when_the_decision_dangles(conn):
    """The bypass the waiver allowed: a wholly unrelated action id."""
    action_id, decision_id, approval_id = _approved(conn)
    other_action, _ = persist_action_and_decision(conn)
    assert other_action != action_id
    _dangle_the_decision(conn, decision_id)

    with pytest.raises(ApprovalBindingMismatchError):
        with owned_transaction(conn):
            consume_approval_for_execution(
                conn, approval_id=approval_id, decision_id=decision_id,
                action_id=other_action, capability_id="cap_unrelated",
                execution_id="exec_nope", active_policy_version=_POLICY,
            )


def test_recovery_refuses_when_the_decision_does_not_resolve(conn):
    """Recovery re-issues authority, so it applies the same binding rule."""
    action_id, decision_id, approval_id = _approved(conn)
    _crash_after_commit(conn, action_id, decision_id, approval_id)
    _dangle_the_decision(conn, decision_id)

    with pytest.raises(ApprovalBindingMismatchError, match="does not resolve"):
        _recover(conn, action_id, decision_id, approval_id)


# ---------------------------------------------------------------------------
# End to end through the real runtime
# ---------------------------------------------------------------------------


class _CrashOnFirstMint:
    """Wraps a connector and fails the FIRST capability mint, then behaves.

    This is the crash window reproduced through the real runtime rather than
    simulated: the consumption and execution claim have already committed, and
    the process dies at the one instruction that would have produced the token.
    """

    def __init__(self, inner):
        self._inner = inner
        self.mints = 0

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def issue_approver_capability(self, *args, **kwargs):
        self.mints += 1
        if self.mints == 1:
            raise RuntimeError("process died before the capability existed")
        return self._inner.issue_approver_capability(*args, **kwargs)


def test_runtime_recovers_a_lost_mint_and_audits_it_as_a_reissue(tmp_path):
    """The whole of Gate 1 item 3, through AgentRuntime.execute.

    Also pins the reason migration 019 exists: consumption must still read as
    having happened exactly once.
    """
    # Imported here: agent_runtime.connectors imports guarded_files, so a
    # module-level import would be circular for this test module's peers.
    from voscus.agent_runtime import AgentRuntime  # noqa: PLC0415
    from voscus.db.audit_hash import verify_audit_chain  # noqa: PLC0415
    from voscus.domain_model.enums import ExecutionStatus  # noqa: PLC0415
    from voscus.guarded_files.models import (  # noqa: PLC0415
        FilesystemActionRequest,
        FilesystemOperation,
    )
    from tests.agent_runtime_support import (  # noqa: PLC0415
        CONTEXT,
        fs_connector,
        make_runtime,
        new_conn,
        resolving_waiter,
    )
    from tests.guarded_files_support import ScriptedGitRunner  # noqa: PLC0415

    (tmp_path / "a.txt").write_text("v1")
    conn = new_conn()
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    _r, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions,
                           waiter=resolving_waiter(conn, db, outcome="approved"), retry_policy=retry_policy_from_config())
    connector = _CrashOnFirstMint(fs_connector(tmp_path, runner=runner))
    request = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="v2",
        overwrite=True,
    )

    # The crash. Authority is spent; no capability exists; nothing was written.
    with pytest.raises(RuntimeError, match="process died"):
        runtime.execute(connector, request, CONTEXT, operation_key="runtime-recovery")
    conn.commit()
    assert (tmp_path / "a.txt").read_text() == "v1"

    approval_id = conn.execute(
        "SELECT escalation_id FROM escalations "
        "WHERE authorization_consumed_at IS NOT NULL"
    ).fetchone()
    assert approval_id is not None, "the crash must leave the approval spent"
    approval_id = approval_id[0]

    # The resume. Same approval, and it must go through.
    result = runtime.execute(
        connector, request, CONTEXT, operation_key="runtime-recovery",
        approval_id=approval_id,
    )
    conn.commit()

    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert (tmp_path / "a.txt").read_text() == "v2"

    counts = dict(conn.execute(
        "SELECT event_type, COUNT(*) FROM audit_log "
        "WHERE event_type IN "
        "('approval_authorization_consumed', 'approval_capability_reissued') "
        "GROUP BY event_type"
    ).fetchall())
    # The point of migration 019. Reusing the consumption event type here would
    # make this read 2, which is indistinguishable from a double-spend.
    assert counts.get("approval_authorization_consumed") == 1
    assert counts.get("approval_capability_reissued") == 1

    # One execution, one consumption, and the token names what the row records.
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    assert result.execution_id == conn.execute(
        "SELECT authorization_execution_id FROM escalations WHERE escalation_id = ?",
        (approval_id,),
    ).fetchone()[0]
    assert verify_audit_chain(conn).valid is True
    conn.close()


def test_github_gateway_recovers_a_lost_mint_and_audits_it_as_a_reissue():
    """The same invariant on the other claim path (audit Gate 1 item 3).

    The gateway has its own ``_claim``; wiring recovery into the runtime does
    nothing for it. Its resume would come from the idempotency ledger, which
    stores the approval id against the key.
    """
    from tests.github_gateway_support import (  # noqa: PLC0415
        ACTOR,
        FakeTransport,
        branch_json,
        make_gateway,
        make_services,
        new_conn,
        resolving_waiter,
    )
    from voscus.github_gateway import DeleteBranch  # noqa: PLC0415

    conn = new_conn()
    db, _ex = make_services(conn)
    transport = (FakeTransport()
                 .route("GET", "/branches/feature", 200, branch_json("f1"))
                 .route("GET", "/repos/octocat/hello-world", 200,
                        {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None))
    gateway = make_gateway(conn, transport,
                           waiter=resolving_waiter(conn, db, outcome="approved"))
    request = DeleteBranch(owner="octocat", repository="hello-world",
                           branch="feature", expected_sha="f1")

    original_issue = gateway._issue  # pylint: disable=protected-access
    state = {"mints": 0}

    def crash_once(*args, **kwargs):
        state["mints"] += 1
        if state["mints"] == 1:
            raise RuntimeError("process died before the capability existed")
        return original_issue(*args, **kwargs)

    gateway._issue = crash_once  # pylint: disable=protected-access

    with pytest.raises(RuntimeError, match="process died"):
        gateway.execute(request, actor=ACTOR, idempotency_key="k1")
    conn.commit()

    # Authority spent, nothing forwarded.
    assert conn.execute(
        "SELECT COUNT(*) FROM escalations WHERE authorization_consumed_at IS NOT NULL"
    ).fetchone()[0] == 1
    assert "DELETE /git/refs/heads/feature" not in [
        f"{m} {p}" for m, p in transport.calls
    ], "the crash must happen before anything reaches GitHub"

    result = gateway.execute(request, actor=ACTOR, idempotency_key="k1")
    conn.commit()
    assert result.github_status_code == 204

    counts = dict(conn.execute(
        "SELECT event_type, COUNT(*) FROM audit_log "
        "WHERE event_type IN "
        "('approval_authorization_consumed', 'approval_capability_reissued') "
        "GROUP BY event_type"
    ).fetchall())
    assert counts.get("approval_authorization_consumed") == 1
    assert counts.get("approval_capability_reissued") == 1
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    conn.close()


def test_gateway_pre_dispatch_crash_releases_lease_and_retry_finishes_once():
    """A caught pre-dispatch crash is immediately resumable by one fenced owner."""
    from tests.github_gateway_support import (  # noqa: PLC0415
        ACTOR,
        FakeTransport,
        branch_json,
        make_gateway,
        make_services,
        new_conn,
        resolving_waiter,
    )
    from voscus.github_gateway import DeleteBranch  # noqa: PLC0415

    conn = new_conn()
    db, _ex = make_services(conn)
    transport = (FakeTransport()
                 .route("GET", "/branches/feature", 200, branch_json("f1"))
                 .route("GET", "/repos/octocat/hello-world", 200,
                        {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None))
    gateway = make_gateway(conn, transport,
                           waiter=resolving_waiter(conn, db, outcome="approved"))
    request = DeleteBranch(owner="octocat", repository="hello-world",
                           branch="feature", expected_sha="f1")

    original_issue = gateway._issue  # pylint: disable=protected-access
    state = {"mints": 0}

    def crash_once(*args, **kwargs):
        state["mints"] += 1
        if state["mints"] == 1:
            raise RuntimeError("process died before the capability existed")
        return original_issue(*args, **kwargs)

    gateway._issue = crash_once  # pylint: disable=protected-access

    with pytest.raises(RuntimeError, match="process died"):
        gateway.execute(request, actor=ACTOR, idempotency_key="k1")
    conn.commit()

    # Authority spent, and nothing ever reached GitHub.
    assert conn.execute(
        "SELECT COUNT(*) FROM escalations WHERE authorization_consumed_at IS NOT NULL"
    ).fetchone()[0] == 1
    assert conn.execute(
        "SELECT status FROM github_gateway_requests WHERE idempotency_key = 'k1'"
    ).fetchone()[0] == "awaiting_approval"

    row = conn.execute(
        "SELECT lease_owner, lease_expires_at, fencing_token "
        "FROM github_gateway_requests WHERE idempotency_key = 'k1'"
    ).fetchone()
    assert row["lease_owner"] is None
    assert row["lease_expires_at"] is None
    assert row["fencing_token"] == 1

    replayed = gateway.execute(request, actor=ACTOR, idempotency_key="k1")
    assert replayed.forwarded is True
    assert replayed.github_status_code == 204
    assert state["mints"] == 2

    # The terminal replay does not forward a second DELETE.
    again = gateway.execute(request, actor=ACTOR, idempotency_key="k1")
    assert again.forwarded is True
    assert conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'github_gateway_forwarded'"
    ).fetchone()[0] == 1
    assert sum(
        1 for method, path in transport.calls
        if method == "DELETE" and path.endswith("/git/refs/heads/feature")
    ) == 1
    conn.close()
