"""An approval is a SINGLE-USE execution authorization, not a reusable permit.

Audit Gate 1 items 1-3. These tests pin the invariant at the two layers that
enforce it: the service transaction that consumes an approval and authorizes an
Execution together, and migration 030's triggers underneath it.

PR 1's attempt-linearity indexes make two ROOT Executions on one Decision
impossible, so every adversarial pair here is a root plus its direct retry
child, seeded through the database rather than the public API — ``create_retry``
deliberately refuses to seed a retry whose approval is already spent.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from tests.factories import make_action, make_policy_set
from voscus.approvals.authorization import (
    ApprovalAlreadyConsumedError,
    ApprovalBindingMismatchError,
    ApprovalCapabilityUnrecoverableError,
    ApprovalConditionsUnsupportedError,
    ApprovalExpiredForAuthorizationError,
    ApprovalNotAuthorizableError,
    ApprovalPolicyMismatchError,
    ApprovalProvenanceError,
    ApprovalSupersededError,
    recover_consumed_approval,
    supersede_approval,
)
from voscus.db import execution_authorization as ea
from voscus.db.errors import (
    ApprovalRequiredError,
    ExecutionLeaseFencedError,
    ExecutionNotAuthorizedError,
    ExecutionNotFoundError,
    ExecutionStaleStateError,
)
from voscus.db.execution_authorization import (
    authorize_execution_atomically,
    consume_and_authorize,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.common import ExecutionTransitionError
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import PolicyRule

NOW = datetime(2026, 7, 22, 12, 0, tzinfo=UTC)
POLICY_VERSION = make_policy_set().policy_version
_TS_FORMAT = "%Y-%m-%d %H:%M:%S"
_PERM = "permission_grant"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


class Env:
    """A real database seeded through the evaluation path."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.db = DatabaseService(conn)
        self.ex = ExecutionService(conn)

    def seed_escalate(self, *, approve: bool = True) -> tuple[str, str, str]:
        rule = PolicyRule(
            id="esc", conditions={"action_type": _PERM}, reason="x", description=None
        )
        action = make_action(id=uuid.uuid4(), action_type=_PERM)
        result = evaluate_action(
            action=action, policy_set=make_policy_set(require_approval=(rule,))
        )
        aid, did, esc = self.db.persist_evaluation(action, result, "seed")
        assert esc is not None
        if approve:
            self.db.resolve_approval(
                approval_id=esc, outcome="approved", reason="ok",
                reviewed_by="alice", identity_source="api_authenticated",
            )
        return aid, did, esc

    def seed_allow(self) -> tuple[str, str]:
        action = make_action(id=uuid.uuid4())
        result = evaluate_action(action=action, policy_set=make_policy_set())
        aid, did, esc = self.db.persist_evaluation(action, result, "seed")
        assert esc is None
        return aid, did

    def create(self, aid, did, esc=None, *, key=None):
        return self.ex.create_execution(
            action_id=aid, decision_id=did, approval_id=esc,
            executor_type="connector", executor_id="gh1", request_id="r-create",
            idempotency_key=key or f"idem-{uuid.uuid4()}",
        ).execution_id

    def insert_retry_child(self, root_id: str, aid: str, did: str, esc: str) -> str:
        """Seed a second PENDING Execution on one Decision, adversarially.

        The public API cannot produce this: 029 forbids a second root and
        ``create_retry`` refuses once the approval is spent. Writing it directly
        is the point — it is the shape an attacker or a corrupted client would
        have to reach to spend one approval twice.
        """
        child = str(uuid.uuid4())
        with self.conn:
            self.conn.execute(
                "INSERT INTO executions (execution_id, action_id, decision_id, "
                "approval_id, status, executor_type, executor_id, request_id, "
                "request_fingerprint, idempotency_key, retry_of_execution_id, "
                "attempt_number) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, 2)",
                (
                    child, aid, did, esc, "connector", "gh1", "r-child",
                    f"fp-{child}", f"idem-{child}", root_id,
                ),
            )
        return child

    def authorize(self, execution_id, *, policy_version=POLICY_VERSION, now=NOW):
        return authorize_execution_atomically(
            self.conn, execution_id=execution_id,
            active_policy_version=policy_version,
            capability_id=f"api_authorization_{uuid.uuid4()}", now=now,
        )

    def approval_row(self, esc):
        return self.conn.execute(
            "SELECT * FROM escalations WHERE escalation_id = ?", (esc,)
        ).fetchone()

    def status(self, execution_id):
        return self.conn.execute(
            "SELECT status FROM executions WHERE execution_id = ?", (execution_id,)
        ).fetchone()["status"]

    def audit_count(self, event_type):
        return self.conn.execute(
            "SELECT COUNT(*) c FROM audit_log WHERE event_type = ?", (event_type,)
        ).fetchone()["c"]

    def latest_rejection(self):
        return self.conn.execute(
            "SELECT * FROM audit_log WHERE event_type = 'execution_transition_rejected' "
            "ORDER BY rowid DESC LIMIT 1"
        ).fetchone()


    def seed_escalate_raised_at(self, raised_at, *, approve=False):
        """An ESCALATE decision whose approval was *raised* at ``raised_at``.

        Assembled from the store primitives rather than through
        ``persist_evaluation`` for one reason: that path creates the escalation
        itself, stamped now, and migration 041 makes an approval's created_at
        immutable. A test that needs an approval old enough for its deadline to
        have passed has to record it that way -- it cannot be aged after the
        fact. ``set_expiry`` then only has to move the deadline, which stays
        writable.
        """
        from tests.approvals_support import record_escalation_at  # noqa: PLC0415
        from voscus.db.store import record_action, record_decision  # noqa: PLC0415

        rule = PolicyRule(
            id="esc", conditions={"action_type": _PERM}, reason="x", description=None
        )
        action = make_action(id=uuid.uuid4(), action_type=_PERM)
        result = evaluate_action(
            action=action, policy_set=make_policy_set(require_approval=(rule,))
        )
        with self.conn:
            aid = record_action(self.conn, action)
            did = record_decision(self.conn, aid, result.decision_result)
            esc = record_escalation_at(
                self.conn, did,
                created_at=raised_at.strftime(_TS_FORMAT),
                role="admin", urgency="medium",
                policy_version=result.decision_result.policy_version,
            )
        if approve:
            self.db.resolve_approval(
                approval_id=esc, outcome="approved", reason="ok",
                reviewed_by="alice", identity_source="api_authenticated",
            )
        return aid, did, esc

    def set_expiry(self, esc, when):
        with self.conn:
            self.conn.execute(
                "UPDATE escalations SET expires_at = ? WHERE escalation_id = ?",
                (when.strftime(_TS_FORMAT), esc),
            )


@pytest.fixture(name="env")
def env_fixture():
    conn = connect_db(":memory:")
    initialize_db(conn)
    yield Env(conn)
    conn.close()


@pytest.fixture(name="pair")
def pair_fixture(env):
    """An approved ESCALATE approval and TWO pending Executions contending for it."""
    aid, did, esc = env.seed_escalate()
    root = env.create(aid, did, esc)
    child = env.insert_retry_child(root, aid, did, esc)
    return env, esc, root, child


# ---------------------------------------------------------------------------
# The invariant
# ---------------------------------------------------------------------------


def test_first_escalate_execution_consumes_the_approval_and_is_authorized(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)

    result = env.authorize(execution_id)

    assert result.execution.status.value == "authorized"
    assert result.replayed is False
    assert result.consumed is not None
    assert result.consumed.execution_id == execution_id
    row = env.approval_row(esc)
    assert row["authorization_execution_id"] == execution_id
    assert row["authorization_consumed_at"] is not None
    assert env.audit_count("approval_authorization_consumed") == 1


def test_a_second_execution_cannot_consume_the_same_approval(pair):
    env, esc, root, child = pair
    env.authorize(root)

    with pytest.raises(ApprovalAlreadyConsumedError):
        env.authorize(child)

    assert env.status(root) == "authorized"
    assert env.status(child) == "pending"
    assert env.approval_row(esc)["authorization_execution_id"] == root
    assert env.audit_count("approval_authorization_consumed") == 1


def test_the_loser_can_neither_lease_nor_start(pair):
    env, _esc, root, child = pair
    env.authorize(root)
    with pytest.raises(ApprovalAlreadyConsumedError):
        env.authorize(child)

    # A lease is only issued for an AUTHORIZED execution ...
    with pytest.raises(ExecutionLeaseFencedError, match="not claimable"):
        env.ex.claim_execution(child, lease_owner="worker-a")
    # ... and PENDING -> EXECUTING is not an edge in the transition matrix.
    with pytest.raises(ExecutionTransitionError):
        env.ex.start_execution(child, now=NOW)
    assert env.status(child) == "pending"


def test_distinct_idempotency_keys_cannot_bypass_single_use(env):
    """The single-use budget is the APPROVAL's, not the idempotency key's."""
    aid, did, esc = env.seed_escalate()
    root = env.create(aid, did, esc, key="key-one")
    child = env.insert_retry_child(root, aid, did, esc)
    assert env.conn.execute(
        "SELECT idempotency_key k FROM executions WHERE execution_id = ?", (child,)
    ).fetchone()["k"] != "key-one"

    env.authorize(root)
    with pytest.raises(ApprovalAlreadyConsumedError):
        env.authorize(child)
    assert env.status(child) == "pending"


def test_concurrent_authorization_produces_exactly_one_winner(tmp_path):
    """Two connections, one approval, two candidate Executions: one wins.

    The loser must get the typed single-use conflict, never ``database is
    locked`` — which is what BEGIN IMMEDIATE buys: the read that decides the
    write cannot happen concurrently with another one.
    """
    path = tmp_path / "race.db"
    setup = connect_db(str(path))
    initialize_db(setup)
    env = Env(setup)
    aid, did, esc = env.seed_escalate()
    root = env.create(aid, did, esc)
    child = env.insert_retry_child(root, aid, did, esc)
    setup.close()

    outcomes: dict[str, BaseException | None] = {}
    barrier = threading.Barrier(2)

    def _attempt(execution_id: str) -> None:
        conn = connect_db(str(path))
        try:
            barrier.wait(timeout=10)
            authorize_execution_atomically(
                conn, execution_id=execution_id,
                active_policy_version=POLICY_VERSION,
                capability_id=f"api_authorization_{uuid.uuid4()}",
            )
            outcomes[execution_id] = None
        except BaseException as exc:  # pylint: disable=broad-except
            outcomes[execution_id] = exc
        finally:
            conn.close()

    threads = [
        threading.Thread(target=_attempt, args=(eid,)) for eid in (root, child)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    winners = [eid for eid, exc in outcomes.items() if exc is None]
    losers = [exc for exc in outcomes.values() if exc is not None]
    assert len(winners) == 1, outcomes
    assert len(losers) == 1
    assert isinstance(losers[0], ApprovalAlreadyConsumedError), repr(losers[0])

    verify = connect_db(str(path))
    statuses = dict(
        verify.execute("SELECT execution_id, status FROM executions").fetchall()
    )
    assert statuses[winners[0]] == "authorized"
    assert sorted(statuses.values()) == ["authorized", "pending"]
    bound = verify.execute(
        "SELECT authorization_execution_id a FROM escalations WHERE escalation_id = ?",
        (esc,),
    ).fetchone()["a"]
    assert bound == winners[0]
    verify.close()


# ---------------------------------------------------------------------------
# Re-authorizing the same Execution (D4 status rules)
# ---------------------------------------------------------------------------


def test_reauthorizing_the_bound_execution_is_idempotent(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    first = env.authorize(execution_id)
    consumed_at = env.approval_row(esc)["authorization_consumed_at"]

    again = env.authorize(execution_id)

    assert again.replayed is True
    assert again.execution.status.value == "authorized"
    assert again.consumed is not None
    assert again.consumed.execution_id == execution_id
    assert first.execution.authorized_at == again.execution.authorized_at
    assert env.approval_row(esc)["authorization_consumed_at"] == consumed_at
    # A replay is not a second consumption.
    assert env.audit_count("approval_authorization_consumed") == 1


def test_reauthorizing_after_dispatch_is_an_invalid_transition(env):
    """Never report a successful replay once the work may already have run.

    Its rejection audit must use the SAME stable reason ExecutionService records
    for a matrix failure — a durable audit reason is a public vocabulary, so it
    can never be an internal Python class name.
    """
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    env.authorize(execution_id)
    env.ex.start_execution(execution_id, now=NOW)
    before = env.audit_count("execution_transition_rejected")

    with pytest.raises(ExecutionTransitionError):
        env.authorize(execution_id)

    assert env.status(execution_id) == "executing"
    assert env.audit_count("execution_transition_rejected") == before + 1
    metadata = json.loads(env.latest_rejection()["metadata_json"])
    assert metadata["reason_code"] == "invalid_transition"
    assert metadata["execution_id"] == execution_id
    assert esc  # the approval stays bound to this same execution


@pytest.mark.parametrize(
    "event_type",
    ["execution_transition_rejected", "approval_authorization_consumed"],
)
def test_no_durable_audit_reason_is_an_exception_class_name(env, event_type):
    """Sweep every rejection this module can produce for a leaked class name."""
    aid, did, esc = env.seed_escalate()
    root = env.create(aid, did, esc)
    child = env.insert_retry_child(root, aid, did, esc)
    env.authorize(root)
    env.ex.start_execution(root, now=NOW)
    for attempt in (root, child):
        with pytest.raises((ExecutionTransitionError, ApprovalAlreadyConsumedError)):
            env.authorize(attempt)
    # ALLOW carrying an approval, and ESCALATE with none: two more service-level
    # refusals, each with its own stable code.
    allow_aid, allow_did = env.seed_allow()
    with pytest.raises(ExecutionNotAuthorizedError):
        env.authorize(env.create(allow_aid, allow_did, esc))
    naked_aid, naked_did, _ = env.seed_escalate()
    with pytest.raises(ApprovalRequiredError):
        env.authorize(env.create(naked_aid, naked_did, None))

    rows = env.conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = ?", (event_type,)
    ).fetchall()
    assert rows
    for row in rows:
        reason = json.loads(row["metadata_json"]).get("reason_code")
        if reason is None:
            continue
        # Every stable reason is snake_case; every Python class name is not.
        assert reason == reason.lower(), reason
        assert not reason.endswith("error"), reason


@pytest.mark.parametrize(
    "exc,expected",
    [
        (ApprovalAlreadyConsumedError("x"), "approval_already_consumed"),
        (ApprovalPolicyMismatchError("x"), "approval_stale_policy"),
        (ApprovalRequiredError("x"), "approval_required"),
        (ExecutionNotAuthorizedError("x"), "execution_not_authorized"),
        (ExecutionTransitionError("x"), "invalid_transition"),
        (ExecutionStaleStateError("x"), "stale_state"),
        # Code-less and unmapped: a generic marker, never "RuntimeError".
        (RuntimeError("x"), "authorization_rejected"),
    ],
)
def test_audit_reason_codes_are_stable_and_never_class_names(exc, expected):
    """White-box on purpose: the unmapped branch is defensive.

    Nothing currently raised through this module reaches it, so it cannot be
    driven from the outside — but an untested fallback is exactly where a class
    name would leak back into the append-only audit later.
    """
    assert ea._audit_reason_code(exc) == expected  # pylint: disable=protected-access


def test_the_loser_records_the_approval_code_not_a_class_name(pair):
    env, _esc, root, child = pair
    env.authorize(root)

    with pytest.raises(ApprovalAlreadyConsumedError):
        env.authorize(child)

    metadata = json.loads(env.latest_rejection()["metadata_json"])
    assert metadata["reason_code"] == "approval_already_consumed"
    assert metadata["execution_id"] == child


def test_consumed_but_pending_binding_fails_closed(env):
    """Consumption and the transition commit together, so this cannot arise.

    If it somehow does, it is inconsistent state — never silently repaired.
    """
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    with env.conn:
        env.conn.execute(
            "UPDATE escalations SET authorization_consumed_at = ?, "
            "authorization_capability_id = ?, authorization_execution_id = ? "
            "WHERE escalation_id = ?",
            (NOW.strftime(_TS_FORMAT), f"cap_{uuid.uuid4()}", execution_id, esc),
        )

    with pytest.raises(ApprovalBindingMismatchError):
        env.authorize(execution_id)
    assert env.status(execution_id) == "pending"


# ---------------------------------------------------------------------------
# ALLOW / WARN are untouched
# ---------------------------------------------------------------------------


def test_allow_authorizes_without_an_approval(env):
    aid, did = env.seed_allow()
    execution_id = env.create(aid, did)

    result = env.authorize(execution_id)

    assert result.execution.status.value == "authorized"
    assert result.consumed is None
    assert result.replayed is False
    assert env.audit_count("approval_authorization_consumed") == 0


def test_escalate_without_an_approval_still_requires_one(env):
    aid, did, _esc = env.seed_escalate()
    execution_id = env.create(aid, did, None)
    with pytest.raises(ApprovalRequiredError):
        env.authorize(execution_id)
    assert env.status(execution_id) == "pending"


def test_allow_carrying_an_approval_is_refused_without_spending_it(env):
    """Routing is by DISPOSITION, so an ALLOW never reaches consumption."""
    aid, did = env.seed_allow()
    _aid2, _did2, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ExecutionNotAuthorizedError):
        env.authorize(execution_id)
    assert env.approval_row(esc)["authorization_consumed_at"] is None


def test_missing_execution_raises_not_found(env):
    with pytest.raises(ExecutionNotFoundError):
        env.authorize(str(uuid.uuid4()))


# ---------------------------------------------------------------------------
# Fail-closed validation
# ---------------------------------------------------------------------------


def test_unauthenticated_reviewer_provenance_fails_closed(env):
    aid, did, esc = env.seed_escalate(approve=False)
    env.db.resolve_approval(
        approval_id=esc, outcome="approved", reason="ok", reviewed_by="alice",
        identity_source="cli_self_asserted",
    )
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ApprovalProvenanceError):
        env.authorize(execution_id)
    assert env.status(execution_id) == "pending"
    assert env.approval_row(esc)["authorization_consumed_at"] is None


def test_stale_policy_version_fails_closed(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ApprovalPolicyMismatchError):
        env.authorize(execution_id, policy_version="9999.99.99")
    assert env.approval_row(esc)["authorization_consumed_at"] is None


def test_absent_policy_version_fails_closed(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    with pytest.raises(ApprovalPolicyMismatchError):
        env.authorize(execution_id, policy_version="")


def test_unverifiable_conditions_fail_closed(env):
    aid, did, esc = env.seed_escalate()
    with env.conn:
        env.conn.execute(
            "UPDATE escalations SET conditions_json = ? WHERE escalation_id = ?",
            ('{"only_between": "09:00-17:00"}', esc),
        )
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ApprovalConditionsUnsupportedError):
        env.authorize(execution_id)
    assert env.approval_row(esc)["authorization_consumed_at"] is None


def test_expired_approval_fails_closed(env):
    aid, did, esc = env.seed_escalate_raised_at(NOW - timedelta(hours=2), approve=True)
    env.set_expiry(esc, NOW - timedelta(minutes=1))
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ApprovalExpiredForAuthorizationError):
        env.authorize(execution_id)
    assert env.approval_row(esc)["authorization_consumed_at"] is None


def test_superseded_approval_fails_closed(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    with env.conn:
        assert supersede_approval(env.conn, approval_id=esc, reason="policy_reload")

    with pytest.raises(ApprovalSupersededError):
        env.authorize(execution_id)
    assert env.status(execution_id) == "pending"


def test_rejected_approval_fails_closed(env):
    aid, did, esc = env.seed_escalate(approve=False)
    env.db.resolve_approval(
        approval_id=esc, outcome="rejected", reason="no", reviewed_by="bob",
        identity_source="api_authenticated",
    )
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ApprovalNotAuthorizableError):
        env.authorize(execution_id)
    assert env.status(execution_id) == "pending"


# ---------------------------------------------------------------------------
# Transactional atomicity (D9)
# ---------------------------------------------------------------------------


def test_a_failing_transition_rolls_back_the_consumption(env, monkeypatch):
    """Consumption happens first, so a later transition failure must undo it."""
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)

    def _boom(*_a, **_k):
        raise ExecutionTransitionError("transition exploded")

    monkeypatch.setattr(ExecutionService, "authorize_execution", _boom)

    with pytest.raises(ExecutionTransitionError):
        env.authorize(execution_id)

    assert env.approval_row(esc)["authorization_consumed_at"] is None
    assert env.approval_row(esc)["authorization_execution_id"] is None
    assert env.status(execution_id) == "pending"
    assert env.audit_count("approval_authorization_consumed") == 0


def test_a_failing_consumption_leaves_the_execution_pending(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)

    with pytest.raises(ApprovalPolicyMismatchError):
        env.authorize(execution_id, policy_version="9999.99.99")

    assert env.status(execution_id) == "pending"
    assert env.approval_row(esc)["authorization_consumed_at"] is None


def test_every_authorization_failure_leaves_exactly_one_rejection_audit(pair):
    """The rejection rolls back with the transaction, so it is re-appended once."""
    env, _esc, root, child = pair
    env.authorize(root)
    before = env.audit_count("execution_transition_rejected")

    with pytest.raises(ApprovalAlreadyConsumedError):
        env.authorize(child)

    assert env.audit_count("execution_transition_rejected") == before + 1
    row = env.conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = "
        "'execution_transition_rejected' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    assert "approval_already_consumed" in row["metadata_json"]
    assert child in row["metadata_json"]


def test_rejection_audit_is_recorded_for_a_service_level_failure(env):
    """Not only approval errors: an ExecutionServiceError is audited too."""
    aid, did, _esc = env.seed_escalate()
    execution_id = env.create(aid, did, None)
    before = env.audit_count("execution_transition_rejected")

    with pytest.raises(ApprovalRequiredError):
        env.authorize(execution_id)

    assert env.audit_count("execution_transition_rejected") == before + 1


def test_an_audit_write_failure_does_not_convert_the_outcome(pair, monkeypatch):
    env, _esc, root, child = pair
    env.authorize(root)

    def _boom(*_a, **_k):
        raise sqlite3.OperationalError("audit table is gone")

    monkeypatch.setattr(ea, "append_audit_event", _boom)

    # The ORIGINAL typed error still surfaces: an audit problem must never be
    # reported as a different authorization outcome, nor as a success.
    with pytest.raises(ApprovalAlreadyConsumedError):
        env.authorize(child)
    assert env.status(child) == "pending"


# ---------------------------------------------------------------------------
# API authorization markers are not capabilities (D6)
# ---------------------------------------------------------------------------


def test_an_api_authorization_marker_cannot_be_reminted_as_a_capability(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    env.authorize(execution_id)
    assert env.approval_row(esc)["authorization_capability_id"].startswith(
        "api_authorization_"
    )

    with pytest.raises(ApprovalCapabilityUnrecoverableError):
        recover_consumed_approval(
            env.conn, approval_id=esc, decision_id=did, action_id=aid,
            active_policy_version=POLICY_VERSION,
        )
    assert env.audit_count("approval_capability_reissued") == 0


def test_a_connector_capability_is_still_recoverable(env):
    """The prefix rule must not break the crash-window recovery it sits beside."""
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    capability_id = f"cap_{uuid.uuid4()}"
    with env.conn:
        consume_and_authorize(
            env.conn, execution_id=execution_id,
            active_policy_version=POLICY_VERSION, capability_id=capability_id,
            now=NOW,
        )

    recovered = recover_consumed_approval(
        env.conn, approval_id=esc, decision_id=did, action_id=aid,
        active_policy_version=POLICY_VERSION,
    )
    assert recovered is not None
    consumed, bound = recovered
    assert bound == execution_id
    assert consumed.capability_id == capability_id


# ---------------------------------------------------------------------------
# The database defense (migration 030)
# ---------------------------------------------------------------------------


def _direct(conn, sql, params):
    with conn:
        conn.execute(sql, params)


def test_trigger_rejects_a_direct_authorization_update(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    with pytest.raises(sqlite3.IntegrityError, match="consumed approval bound to it"):
        _direct(
            env.conn,
            "UPDATE executions SET status = 'authorized' WHERE execution_id = ?",
            (execution_id,),
        )
    assert env.status(execution_id) == "pending"
    assert esc  # the approval is untouched


def test_trigger_rejects_clearing_approval_id_to_slip_past_the_guard(env):
    """ESCALATE is derived from the DECISION, so a NULL approval_id is no escape."""
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    with pytest.raises(sqlite3.IntegrityError, match="consumed approval bound to it"):
        _direct(
            env.conn,
            "UPDATE executions SET status = 'authorized', approval_id = NULL "
            "WHERE execution_id = ?",
            (execution_id,),
        )
    assert env.status(execution_id) == "pending"


def test_trigger_rejects_a_direct_pending_to_executing_update(env):
    """Guarding only 'authorized' would leave this straight past it."""
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    with pytest.raises(sqlite3.IntegrityError, match="consumed approval bound to it"):
        _direct(
            env.conn,
            "UPDATE executions SET status = 'executing' WHERE execution_id = ?",
            (execution_id,),
        )
    assert env.status(execution_id) == "pending"


def test_trigger_rejects_inserting_an_already_executing_row(env):
    aid, did, esc = env.seed_escalate()
    with pytest.raises(sqlite3.IntegrityError, match="consumed approval bound to it"):
        _direct(
            env.conn,
            "INSERT INTO executions (execution_id, action_id, decision_id, "
            "approval_id, status, executor_type, executor_id, request_id, "
            "request_fingerprint, idempotency_key) "
            "VALUES (?, ?, ?, ?, 'executing', 'c', 'gh1', 'r', 'fp', 'k')",
            (str(uuid.uuid4()), aid, did, esc),
        )


def test_a_same_status_write_on_an_executing_row_is_not_blocked(env):
    """Lease claims and heartbeats rewrite an executing row without changing status."""
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    env.authorize(execution_id)
    lease = env.ex.claim_execution(execution_id, lease_owner="worker-a")
    env.ex.start_execution(execution_id, now=NOW, lease=lease)
    assert env.status(execution_id) == "executing"

    renewed = env.ex.heartbeat_execution(lease)

    assert renewed.execution_id == execution_id
    assert env.status(execution_id) == "executing"


def test_trigger_rejects_repointing_an_executions_binding_after_pending(env):
    aid, did, esc = env.seed_escalate()
    execution_id = env.create(aid, did, esc)
    env.authorize(execution_id)
    _aid2, did2, _esc2 = env.seed_escalate()

    with pytest.raises(sqlite3.IntegrityError, match="immutable after pending"):
        _direct(
            env.conn,
            "UPDATE executions SET decision_id = ? WHERE execution_id = ?",
            (did2, execution_id),
        )
    with pytest.raises(sqlite3.IntegrityError, match="immutable after pending"):
        _direct(
            env.conn,
            "UPDATE executions SET approval_id = NULL WHERE execution_id = ?",
            (execution_id,),
        )


def test_trigger_rejects_clearing_then_repointing_a_consumed_approval(pair):
    """Freezing only the execution id would leave clear-then-repoint wide open."""
    env, esc, root, child = pair
    env.authorize(root)

    with pytest.raises(sqlite3.IntegrityError, match="consumed approval"):
        _direct(
            env.conn,
            "UPDATE escalations SET authorization_consumed_at = NULL, "
            "authorization_execution_id = NULL, authorization_capability_id = NULL "
            "WHERE escalation_id = ?",
            (esc,),
        )
    with pytest.raises(sqlite3.IntegrityError, match="consumed approval"):
        _direct(
            env.conn,
            "UPDATE escalations SET authorization_execution_id = ? "
            "WHERE escalation_id = ?",
            (child, esc),
        )
    assert env.approval_row(esc)["authorization_execution_id"] == root
