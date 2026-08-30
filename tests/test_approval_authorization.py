"""The authority boundary: audit Gate 1 items 1, 2, 3 and 5.

Every test here fails against the code as it was before this gate. Before it,
``GuardedFilesystem.authorize(assessment, approver=AGENT)`` minted an approver
capability from an identity the caller chose, and ``capability=`` let any holder
of that object skip preflight, policy and audit entirely. An agent could
approve, and then execute, its own ESCALATE.

Authority now derives from exactly one thing: an ``escalations`` row that is
approved, authenticated, bound to this decision and action, unexpired,
unconditioned, policy-current and unspent — verified and spent inside the same
transaction that claims the execution.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from voscus.approvals.authorization import (
    AUTHENTICATED_IDENTITY_SOURCE,
    ApprovalAlreadyConsumedError,
    ApprovalAuthorizationError,
    ApprovalBindingMismatchError,
    ApprovalCancelledForAuthorizationError,
    ApprovalConditionsUnsupportedError,
    ApprovalExpiredForAuthorizationError,
    ApprovalNotAuthorizableError,
    ApprovalPolicyMismatchError,
    ApprovalProvenanceError,
    ApprovalRejectedForAuthorizationError,
    ApprovalSupersededError,
    ConsumedApproval,
    consume_approval_for_execution,
    load_approval_binding,
)
from voscus.agent_runtime import ApprovalNotRequiredError
from voscus.db.migration_runner import apply_migrations
from voscus.db.operation_ledger import LedgerConflictError
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.guarded_files.errors import AuthorizationRequiredError
from voscus.guarded_files.models import FilesystemDeleteResult, FilesystemWriteResult
from tests.approval_flow_support import APPROVER_ID, approve
from tests.guarded_files_support import AGENT, make_gfs

_MIGRATIONS = Path("src/voscus/db/migrations")


# ---------------------------------------------------------------------------
# Fixture: a real escalation, produced the way a real caller produces one
# ---------------------------------------------------------------------------


class _Escalated:
    """A guarded filesystem sitting on one pending, persisted ESCALATE."""

    def __init__(self, tmp_path: Path) -> None:
        (tmp_path / "a.txt").write_text("payload")
        self.workspace = tmp_path
        self.gfs, self.conn = make_gfs(tmp_path)
        with pytest.raises(AuthorizationRequiredError) as escalated:
            self.resume()
        self.approval_id: str = escalated.value.approval_id

    def resume(self, approval_id: str | None = None):
        """Re-invoke the SAME operation, optionally with an approval."""
        return self.gfs.delete("a.txt", actor=AGENT, operation_key="approval-test-operation", approval_id=approval_id)

    def row(self) -> sqlite3.Row:
        return self.conn.execute(
            "SELECT * FROM escalations WHERE escalation_id = ?", (self.approval_id,)
        ).fetchone()

    def set(self, **columns: object) -> None:
        """Force escalation columns no supported route can produce."""
        assignments = ", ".join(f"{name} = ?" for name in columns)
        with self.conn:
            self.conn.execute(
                f"UPDATE escalations SET {assignments} WHERE escalation_id = ?",
                (*columns.values(), self.approval_id),
            )

    def counts(self) -> tuple[int, int]:
        return (
            self.conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0],
            self.conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0],
        )


@pytest.fixture(name="escalated")
def _escalated_fixture(tmp_path: Path) -> _Escalated:
    return _Escalated(tmp_path)


# ---------------------------------------------------------------------------
# Item 1 — the caller-minted approval APIs are gone
# ---------------------------------------------------------------------------


def test_authorize_method_is_absent_from_every_facade():
    from voscus.guarded_files import GuardedFilesystem  # noqa: PLC0415
    from voscus.guarded_git import GuardedGit  # noqa: PLC0415
    from voscus.guarded_shell import GuardedShell  # noqa: PLC0415

    for facade in (GuardedFilesystem, GuardedShell, GuardedGit):
        assert not hasattr(facade, "authorize"), facade.__name__


def test_no_facade_method_accepts_a_capability_or_approver_argument():
    """The two bypasses are gone from the signatures, not merely discouraged.

    ``capability=`` short-circuited to the executor; ``approver=`` minted an
    approver capability from a caller-chosen identity. Neither can be passed.
    """
    import inspect  # noqa: PLC0415

    from voscus.guarded_files import GuardedFilesystem  # noqa: PLC0415
    from voscus.guarded_git import GuardedGit  # noqa: PLC0415
    from voscus.guarded_shell import GuardedShell  # noqa: PLC0415

    surface = {
        GuardedFilesystem: ("read", "write", "delete", "mkdir", "rename", "move"),
        GuardedShell: ("run",),
        GuardedGit: ("commit", "push"),
    }
    for facade, methods in surface.items():
        for name in methods:
            params = inspect.signature(getattr(facade, name)).parameters
            assert "capability" not in params, f"{facade.__name__}.{name}"
            assert "approver" not in params, f"{facade.__name__}.{name}"
            assert "approval_id" in params, f"{facade.__name__}.{name}"


def test_consumed_approval_cannot_be_constructed_externally():
    """The only producer is consume_approval_for_execution.

    This is what makes an approver capability unrepresentable without a
    committed consumption: the minting chain accepts nothing else, and nothing
    outside the approvals module holds the construction token.
    """
    with pytest.raises(ApprovalAuthorizationError):
        ConsumedApproval(
            object(),
            approval_id="esc-1", decision_id="dec-1", action_id="act-1",
            reviewer="anyone", identity_source=AUTHENTICATED_IDENTITY_SOURCE,
            capability_id="cap-1", execution_id="exe-1",
            consumed_at="2026-08-01 00:00:00",
        )


# ---------------------------------------------------------------------------
# Item 2 — authority derives only from a persisted, authenticated record
# ---------------------------------------------------------------------------


def test_consumption_rejects_a_pending_approval(escalated: _Escalated):
    with pytest.raises(ApprovalNotAuthorizableError):
        escalated.resume(escalated.approval_id)
    assert escalated.counts()[0] == 0


@pytest.mark.parametrize(
    ("outcome", "error_type"),
    [
        ("rejected", ApprovalRejectedForAuthorizationError),
        ("cancelled", ApprovalCancelledForAuthorizationError),
    ],
)
def test_consumption_rejects_a_non_approved_outcome(
    escalated: _Escalated, outcome: str, error_type: type[ApprovalNotAuthorizableError],
):
    DatabaseService(escalated.conn).resolve_approval(
        approval_id=escalated.approval_id, outcome=outcome, reason="operator said no",
        reviewed_by=APPROVER_ID, identity_source=AUTHENTICATED_IDENTITY_SOURCE,
    )
    with pytest.raises(error_type):
        escalated.resume(escalated.approval_id)
    assert (escalated.workspace / "a.txt").exists()


@pytest.mark.parametrize(
    "identity_source", ["cli_self_asserted", "api_self_asserted", "api_shared_credential"]
)
def test_consumption_rejects_a_self_asserted_reviewer(
    escalated: _Escalated, identity_source: str
):
    """A reviewer string the caller chose is not provenance.

    Only ``api_authenticated`` qualifies. ``api_shared_credential`` is refused
    too: a shared key identifies a credential, not a person.
    """
    DatabaseService(escalated.conn).resolve_approval(
        approval_id=escalated.approval_id, outcome="approved", reason="looks fine",
        reviewed_by=APPROVER_ID, identity_source=identity_source,
    )
    with pytest.raises(ApprovalProvenanceError):
        escalated.resume(escalated.approval_id)
    assert (escalated.workspace / "a.txt").exists()


def test_resolved_approval_records_the_authenticated_principal(escalated: _Escalated):
    approve(escalated.conn, escalated.approval_id)
    row = escalated.row()
    assert row["reviewer"] == APPROVER_ID
    assert row["identity_source"] == AUTHENTICATED_IDENTITY_SOURCE


def test_consumption_rejects_an_approval_carrying_conditions(escalated: _Escalated):
    """Voscus has no condition evaluator, so a condition fails closed.

    The route rejects a supplied ``conditions``, which makes this state
    unreachable through the API — this is the invariant that survives the route
    ever being loosened.
    """
    approve(escalated.conn, escalated.approval_id)
    escalated.set(conditions_json='{"only_between": "09:00-17:00"}')
    with pytest.raises(ApprovalConditionsUnsupportedError):
        escalated.resume(escalated.approval_id)


def test_consumption_rejects_a_stale_policy_version(escalated: _Escalated):
    approve(escalated.conn, escalated.approval_id)
    escalated.set(policy_version="a-policy-that-is-no-longer-active")
    with pytest.raises(ApprovalPolicyMismatchError):
        escalated.resume(escalated.approval_id)


def test_consumption_rejects_an_expired_approval(escalated: _Escalated):
    approve(escalated.conn, escalated.approval_id)
    # The deadline is set to the approval's own creation instant: already
    # elapsed, and still >= created_at. A fixed 2020 constant would put the
    # deadline before the approval existed, which migration 041 now refuses --
    # and rightly, since production can never produce that row: expires_at is
    # always created_at + ttl.
    escalated.set(expires_at=escalated.row()["created_at"])
    with pytest.raises(ApprovalExpiredForAuthorizationError):
        escalated.resume(escalated.approval_id)


def test_consumption_rejects_an_unknown_approval(escalated: _Escalated):
    with pytest.raises(ApprovalNotAuthorizableError):
        escalated.resume("00000000-0000-0000-0000-000000000000")


def test_consumption_rejects_a_wrong_decision_binding(tmp_path: Path):
    """An approval granted for one operation cannot authorize another."""
    (tmp_path / "a.txt").write_text("payload")
    (tmp_path / "b.txt").write_text("other")
    gfs, conn = make_gfs(tmp_path)

    with pytest.raises(AuthorizationRequiredError) as first:
        gfs.delete("a.txt", actor=AGENT, operation_key="approval-test-operation")
    approve(conn, first.value.approval_id)

    with pytest.raises(LedgerConflictError):
        gfs.delete("b.txt", actor=AGENT, operation_key="approval-test-operation", approval_id=first.value.approval_id)
    assert (tmp_path / "b.txt").exists()


# ---------------------------------------------------------------------------
# Item 3 — consumed exactly once, atomically with the execution claim
# ---------------------------------------------------------------------------


def test_approval_consumed_atomically_with_the_execution_claim(escalated: _Escalated):
    approve(escalated.conn, escalated.approval_id)
    escalated.resume(escalated.approval_id)

    row = escalated.row()
    execution = escalated.conn.execute(
        "SELECT execution_id, approval_id, metadata_json FROM executions"
    ).fetchone()
    assert row["authorization_consumed_at"] is not None
    # The approval names the execution that spent it, and the execution names
    # the approval — neither can exist without the other.
    assert row["authorization_execution_id"] == execution["execution_id"]
    assert execution["approval_id"] == escalated.approval_id


def test_consumption_records_the_capability_it_minted(escalated: _Escalated):
    """The stamped capability id is the one the capability actually carries.

    It is generated before the claim transaction and reused at minting, so the
    escalation row, the execution metadata and the capability object all name
    the same capability rather than three different ones.
    """
    import json  # noqa: PLC0415

    approve(escalated.conn, escalated.approval_id)
    escalated.resume(escalated.approval_id)

    row = escalated.row()
    metadata = json.loads(
        escalated.conn.execute("SELECT metadata_json FROM executions").fetchone()[0]
    )
    assert row["authorization_capability_id"] is not None
    assert metadata["capability_id"] == row["authorization_capability_id"]


def test_a_spent_approval_cannot_authorize_a_second_execution(escalated: _Escalated):
    approve(escalated.conn, escalated.approval_id)
    escalated.resume(escalated.approval_id)
    consumed_at = escalated.row()["authorization_consumed_at"]

    # Recreate the target so the request itself is reproducible; the approval
    # is what has been spent.
    (escalated.workspace / "a.txt").write_text("payload")
    replay = escalated.resume(escalated.approval_id)
    assert isinstance(replay, FilesystemDeleteResult)
    assert (escalated.workspace / "a.txt").exists()

    assert escalated.counts()[0] == 1
    # The original consumption is untouched: history is not rewritten by a
    # failed second attempt.
    assert escalated.row()["authorization_consumed_at"] == consumed_at


def test_no_execution_and_no_consumption_when_the_approval_is_unusable(
    escalated: _Escalated,
):
    """A refused authorization leaves nothing behind — not even a claimed row."""
    approve(escalated.conn, escalated.approval_id)
    escalated.set(policy_version="stale")
    with pytest.raises(ApprovalPolicyMismatchError):
        escalated.resume(escalated.approval_id)

    executions, _decisions = escalated.counts()
    assert executions == 0
    assert escalated.row()["authorization_consumed_at"] is None


def test_a_superseded_approval_can_never_authorize(escalated: _Escalated):
    approve(escalated.conn, escalated.approval_id)
    escalated.set(
        authorization_superseded_at="2026-08-01 00:00:00",
        authorization_superseded_reason="legacy_approval_without_authenticated_provenance",
    )
    with pytest.raises(ApprovalSupersededError):
        escalated.resume(escalated.approval_id)


def test_legacy_approvals_are_superseded_by_migration_018(tmp_path: Path):
    """Approvals that predate the checks fail closed, by migration.

    An approval granted before provenance and policy binding existed cannot
    retroactively be shown to have passed them, so 018 marks every pre-existing
    row superseded. It stays readable and auditable; it can never authorize.
    """
    staged = tmp_path / "migrations"
    staged.mkdir()
    shipped = sorted(_MIGRATIONS.glob("*.sql"))
    pre_018 = [p for p in shipped if int(p.stem.split("_", 1)[0]) < 18]
    for path in pre_018:
        shutil.copy(path, staged / path.name)

    conn = connect_db(str(tmp_path / "voscus.db"))
    apply_migrations(conn, staged)
    with conn:
        conn.execute(
            "INSERT INTO actions (action_id, timestamp, agent_id, action_type, "
            "target_system, target_resource, payload_json) "
            "VALUES ('act-1', '2026-01-01T00:00:00Z', 'agent-1', 'data_mutate', "
            "'filesystem', 'a.txt', '{}')"
        )
        conn.execute(
            "INSERT INTO decisions (decision_id, action_id, decision, "
            "triggered_rules_json, risk_scores_json, blast_radius_json) "
            "VALUES ('dec-1', 'act-1', 'ESCALATE', '[]', '{}', '{}')"
        )
        conn.execute(
            "INSERT INTO escalations (escalation_id, decision_id, role, urgency, "
            "status, reviewer, review_outcome) "
            "VALUES ('esc-1', 'dec-1', 'admin', 'high', 'approved', 'someone', "
            "'approved')"
        )

    # Now apply 018 on top of that history.
    for path in shipped:
        if path.name not in {p.name for p in pre_018}:
            shutil.copy(path, staged / path.name)
    apply_migrations(conn, staged)

    row = conn.execute(
        "SELECT * FROM escalations WHERE escalation_id = 'esc-1'"
    ).fetchone()
    try:
        assert row["status"] == "approved"  # still readable, still auditable
        assert row["authorization_superseded_at"] is not None
        assert (
            row["authorization_superseded_reason"]
            == "legacy_approval_without_authenticated_provenance"
        )
        assert row["identity_source"] is None  # a guess would have been worse
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Item 5 — every mutation goes through the governed path
# ---------------------------------------------------------------------------


def test_escalate_raises_immediately_and_does_not_block(tmp_path: Path):
    """ESCALATE must not wait out the runtime's 300 s approval_timeout.

    The facade drives the runtime in no-wait mode. If it ever stopped doing so,
    this test would hang rather than fail — so the elapsed time is asserted,
    using the fact that nothing resolves the approval.
    """
    import time  # noqa: PLC0415

    (tmp_path / "a.txt").write_text("payload")
    gfs, _conn = make_gfs(tmp_path)
    started = time.monotonic()
    with pytest.raises(AuthorizationRequiredError) as escalated:
        gfs.delete("a.txt", actor=AGENT, operation_key="approval-test-operation")
    assert time.monotonic() - started < 10.0
    assert escalated.value.approval_id


def test_facade_returns_the_connector_result_not_the_runtime_result(tmp_path: Path):
    """Delegating to the runtime did not change what callers get back."""
    gfs, _conn = make_gfs(tmp_path)
    result = gfs.write("new.txt", "data", actor=AGENT, operation_key="approval-test-operation")
    assert isinstance(result, FilesystemWriteResult)
    assert result.created is True


def test_every_facade_mutation_creates_action_decision_and_execution_rows(
    tmp_path: Path,
):
    """The standalone pipeline is gone: a facade call is a governed execution.

    It used to write audit events only — no action, no decision, no execution —
    so nothing downstream could tell that a mutation had happened.
    """
    gfs, conn = make_gfs(tmp_path)
    gfs.write("new.txt", "data", actor=AGENT, operation_key="approval-test-operation")

    for table in ("actions", "decisions", "executions"):
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 1, table
    execution = conn.execute(
        "SELECT status, decision_id, approval_id FROM executions"
    ).fetchone()
    decision_id = conn.execute("SELECT decision_id FROM decisions").fetchone()[0]
    assert execution["status"] == "succeeded"
    assert execution["decision_id"] == decision_id
    assert execution["approval_id"] is None  # an ALLOW carries no approval


def test_resume_with_approval_id_executes_exactly_once(escalated: _Escalated):
    """The resume does not persist a second decision for the same approval."""
    approve(escalated.conn, escalated.approval_id)
    escalated.resume(escalated.approval_id)

    executions, decisions = escalated.counts()
    assert executions == 1
    assert decisions == 1  # the resume reuses the approved decision
    assert not (escalated.workspace / "a.txt").exists()


def test_an_approval_id_is_refused_when_the_operation_no_longer_escalates(
    tmp_path: Path,
):
    """Fail closed rather than silently ignore the caller's approval_id."""
    (tmp_path / "a.txt").write_text("payload")
    gfs, conn = make_gfs(tmp_path)
    with pytest.raises(AuthorizationRequiredError) as escalated:
        gfs.delete("a.txt", actor=AGENT, operation_key="approval-test-operation")
    approve(conn, escalated.value.approval_id)

    # A plain create is ALLOW; presenting an approval for it is a contradiction.
    with pytest.raises(ApprovalNotRequiredError):
        gfs.write("fresh.txt", "data", actor=AGENT,
                  operation_key="approval-not-required-operation",
                  approval_id=escalated.value.approval_id)
    assert not (tmp_path / "fresh.txt").exists()


def _fail_after_consumption(monkeypatch: pytest.MonkeyPatch) -> None:
    """Break the LAST statement inside the claim transaction.

    ``append_audit_event`` runs after ``consume_approval_for_execution`` and
    before the commit, so failing it is the only way to reach the state this
    gate has to survive: the approval stamped consumed, in a transaction that
    then dies.
    """
    from voscus.agent_runtime import runtime as runtime_module  # noqa: PLC0415

    def _explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("the claim failed after the approval was consumed")

    monkeypatch.setattr(runtime_module, "append_audit_event", _explode)


def test_failed_execution_claim_rolls_back_the_consumption(
    escalated: _Escalated, monkeypatch: pytest.MonkeyPatch
):
    """Consumption and the execution claim are one transaction, or neither.

    Were they separate commits, the approval could be spent with no execution
    to show for it — permanently unusable, for a reason no operator could see.
    """
    approve(escalated.conn, escalated.approval_id)
    _fail_after_consumption(monkeypatch)

    with pytest.raises(RuntimeError):
        escalated.resume(escalated.approval_id)

    row = escalated.row()
    assert row["authorization_consumed_at"] is None, "consumption must roll back"
    assert row["authorization_execution_id"] is None
    assert escalated.counts()[0] == 0, "no execution row may survive"
    assert (escalated.workspace / "a.txt").exists(), "nothing executed"

    # The approval is still spendable: a rolled-back attempt must not silently
    # cost the operator their approval.
    monkeypatch.undo()
    escalated.resume(escalated.approval_id)
    assert escalated.row()["authorization_consumed_at"] is not None


def test_no_capability_is_minted_when_the_consumption_rolls_back(
    escalated: _Escalated, monkeypatch: pytest.MonkeyPatch
):
    """Minting happens after the commit, so a rollback leaves no live capability.

    Minting inside the transaction would leave a usable approver capability in
    the process-local registry for a consumption the database never accepted.
    """
    approve(escalated.conn, escalated.approval_id)
    _runtime, connector = escalated.gfs._runtime()  # pylint: disable=protected-access
    registry = connector._registry  # pylint: disable=protected-access
    before = len(registry._entries)  # pylint: disable=protected-access

    _fail_after_consumption(monkeypatch)
    with pytest.raises(RuntimeError):
        escalated.resume(escalated.approval_id)

    assert len(registry._entries) == before  # pylint: disable=protected-access


def _active_policy_version(conn, decision_id: str) -> str:
    """The policy version the decision was recorded under.

    Passing the real value keeps this test aimed at the compare-and-swap: a
    deliberately wrong version would fail earlier, on policy binding, and prove
    nothing about single-use consumption.
    """
    row = conn.execute(
        "SELECT policy_version FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    assert row and row[0], "the decision must record a policy version"
    return row[0]


def test_consumption_is_a_single_use_compare_and_swap(escalated: _Escalated):
    """The CAS, not the advisory checks, is what makes consumption single-use.

    Driven directly rather than through the facade: a facade replay is stopped
    earlier, by the binding check, because deleting the file moves the state the
    approval was granted against. That is correct but it tests a different
    thing. Under real contention — two resumes that both assess before either
    commits — the CAS is the only arbiter, so it is exercised on its own here.
    """
    approve(escalated.conn, escalated.approval_id)
    escalated.resume(escalated.approval_id)

    execution_id = escalated.conn.execute(
        "SELECT execution_id FROM executions"
    ).fetchone()[0]
    binding = load_approval_binding(escalated.conn, escalated.approval_id)

    with pytest.raises(ApprovalAlreadyConsumedError):
        with escalated.conn:
            consume_approval_for_execution(
                escalated.conn,
                approval_id=escalated.approval_id,
                decision_id=binding.decision_id,
                action_id=binding.action_id,
                capability_id="cap-a-second-time",
                execution_id=execution_id,
                # Required, and deliberately correct here: the point of this
                # test is that the CAS refuses a second spend even when every
                # advisory check — including policy binding — passes.
                active_policy_version=_active_policy_version(escalated.conn,
                                                             binding.decision_id),
            )

    # The first consumption still names its own capability, not the second's.
    assert escalated.row()["authorization_capability_id"] != "cap-a-second-time"
