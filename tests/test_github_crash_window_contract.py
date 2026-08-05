"""Contract regressions guarding the GitHub crash-window matrix.

Deliberately separate from ``tests/test_github_crash_window_matrix.py``: that
module must contain exactly the 28 cells so its JUnit report can be validated
against an exact required set. Everything that guards the matrix rather than
being a cell lives here — UNKNOWN-preservation negatives, races, the two
post-dispatch reason literals the matrix does not induce, surface drift, the
structural no-skip guard, and the scoped-reconciliation defect this work found.
"""

from __future__ import annotations

import ast
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from scripts.release_evidence_manifest import (
    GITHUB_CRASH_CONTRACT_SOURCES,
    GITHUB_CRASH_OPERATIONS,
    GITHUB_CRASH_WINDOWS,
)
from tests.github_crash_matrix_support import (
    CASES,
    DEFAULT_PROJECT_SCOPE,
    OWNER,
    PROTECTED_BRANCH,
    REPOSITORY,
    ROOT,
    agent_client,
    assert_provider_mutations,
    build_recovery_verifier,
    evidence,
    ledger_row,
    open_db,
    operation_enum,
    operator_client,
    seed_state,
    start_in_thread,
    start_lifecycle,
)
from tests.github_gateway_support import (
    ACTOR,
    FakeTransport,
    make_config,
    make_gateway,
    new_conn,
    pr_json,
)
from voscus.github_gateway import CreatePullRequest, GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import GitHubGatewayError
from voscus.github_gateway.models import GitHubOperation
from voscus.github_gateway.recovery import GitHubEvidenceVerifier
from voscus.reconcile import Reconciler
from voscus_sdk.exceptions import VoscusError
from voscus_sdk.models.github import DeleteBranch

pytestmark = pytest.mark.integration

_CREATE_PR = "github.create_pull_request"


def _induce_unknown(server, case, key: str, *, applied: bool) -> None:
    """Lose the provider response, with or without the mutation landing."""
    server.store.update(lose_response=True, apply_before_losing=applied)
    with pytest.raises(VoscusError):
        with agent_client(server.base_url) as client:
            client.github.execute(case.build(), idempotency_key=key)
    server.store.update(lose_response=False, apply_before_losing=True)


def _reconciler(connection: sqlite3.Connection, provider_root: Path) -> Reconciler:
    return Reconciler(
        connection, evidence_verifier=build_recovery_verifier(provider_root),
        evidence_retry_interval_seconds=0,
    )


# ---------------------------------------------------------------------------
# UNKNOWN is preserved when the evidence is not conclusive
# ---------------------------------------------------------------------------


def test_unknown_is_preserved_when_the_provider_never_applied_the_mutation(tmp_path):
    """Zero matching remote state must leave both records UNKNOWN, not 'failed'.

    The caller cannot distinguish "never applied" from "applied but unreported",
    so neither may the recovery path. It reads, finds nothing that matches the
    desired state, and declines to conclude anything.
    """
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:zero-match"
    try:
        _induce_unknown(server, case, key, applied=False)
        # The call was attempted and recorded; the provider state was not changed.
        assert_provider_mutations(server.store, case, 1)
        assert server.store.load()["pulls"] == {}
    finally:
        server.shutdown()

    connection = open_db(server.db_path)
    try:
        result = _reconciler(connection, server.provider_root).run_once()
        assert result.evidence_scanned == 1, result.as_dict()
        assert result.evidence_resolved == 0, result.as_dict()
        assert result.evidence_inconclusive == 1, result.as_dict()
        row = ledger_row(connection, key)
        assert row["status"] == "unknown", dict(row)
        assert row["safe_result_json"] is None, dict(row)
        execution = connection.execute(
            "SELECT status, last_reconciliation_attempt_at FROM executions "
            "WHERE execution_id = ?", (row["execution_id"],),
        ).fetchone()
        assert execution["status"] == "unknown", dict(execution)
        # An inconclusive read still stamps a bounded retry marker.
        assert execution["last_reconciliation_attempt_at"] is not None
    finally:
        connection.close()
    # No redispatch was attempted while resolving.
    assert_provider_mutations(server.store, case, 1)


def test_unknown_is_preserved_when_remote_state_does_not_match_desired_state(tmp_path):
    """A pull request that exists but differs must not attest this operation."""
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:mismatch"
    try:
        _induce_unknown(server, case, key, applied=True)
    finally:
        server.shutdown()

    # Someone edits the pull request title after the fact: the content digest
    # the gateway recorded before dispatch no longer matches.
    state = server.store.load()
    number = next(iter(state["pulls"]))
    state["pulls"][number]["title"] = "a different title entirely"
    server.store.save(state)

    connection = open_db(server.db_path)
    try:
        result = _reconciler(connection, server.provider_root).run_once()
        assert result.evidence_resolved == 0, result.as_dict()
        assert ledger_row(connection, key)["status"] == "unknown"
    finally:
        connection.close()


def test_unknown_is_preserved_when_multiple_remote_candidates_match(tmp_path):
    """Two open pull requests for the same head/base cannot identify one result."""
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:multi-match"
    try:
        _induce_unknown(server, case, key, applied=True)
    finally:
        server.shutdown()

    state = server.store.load()
    number = next(iter(state["pulls"]))
    duplicate = dict(state["pulls"][number])
    duplicate["number"] = 777
    state["pulls"]["777"] = duplicate
    server.store.save(state)

    connection = open_db(server.db_path)
    try:
        # Without a correlation id the verifier lists candidates; two exact
        # matches are ambiguous and must not be resolved by picking one.
        connection.execute(
            "UPDATE github_gateway_requests SET external_correlation_id = NULL "
            "WHERE idempotency_key = ?", (key,),
        )
        connection.commit()
        result = _reconciler(connection, server.provider_root).run_once()
        assert result.evidence_resolved == 0, result.as_dict()
        assert ledger_row(connection, key)["status"] == "unknown"
    finally:
        connection.close()


def test_malformed_provider_evidence_is_an_error_not_a_resolution(tmp_path):
    """A well-formed 200 of the wrong JSON type is an outage, not "no match".

    The distinction matters: an inconclusive read is a normal, healthy outcome
    that backs off quietly, whereas a malformed one means the provider view
    cannot be trusted and must fail the sweep's health signal.
    """
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:malformed"
    try:
        _induce_unknown(server, case, key, applied=True)
    finally:
        server.shutdown()

    server.store.update(malformed_listing=True)

    connection = open_db(server.db_path)
    try:
        result = _reconciler(connection, server.provider_root).run_once()
        assert result.evidence_resolved == 0, result.as_dict()
        assert result.succeeded is False, result.as_dict()
        assert result.errors == ["EvidenceInspectionError"], result.as_dict()
        assert ledger_row(connection, key)["status"] == "unknown"
    finally:
        connection.close()
    assert_provider_mutations(server.store, case, 1)


def test_stale_operator_evidence_cannot_resolve_an_unknown(tmp_path):
    """A descriptor that was true a while ago is not proof that it is true now.

    The verifier re-reads GitHub and re-attests whatever an operator submits, so
    an aged ``observed_at`` fails closed even when every other field still
    matches reality. Covered here over the authenticated operator API rather
    than only against the verifier object.
    """
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:stale"
    try:
        _induce_unknown(server, case, key, applied=True)
        with operator_client(server.base_url) as operator:
            pending = next(
                item for item in operator.recovery.list(status="unknown")
                if item.operation == "github.create_pull_request"
            )
            observation = operator.recovery.observe_evidence(pending.operation_ref)
            stale = {
                **dict(observation.evidence),
                "observed_at": (
                    datetime.now(UTC) - timedelta(hours=1)
                ).isoformat(),
            }
            with pytest.raises(VoscusError):
                operator.recovery.resolve(
                    pending.operation_ref, outcome=observation.outcome,
                    reason="operator submits an aged descriptor",
                    evidence=stale, idempotency_key=f"{key}-stale",
                )
    finally:
        server.shutdown()

    connection = open_db(server.db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "unknown", dict(row)
        assert row["safe_result_json"] is None, dict(row)
    finally:
        connection.close()
    assert_provider_mutations(server.store, case, 1)


# ---------------------------------------------------------------------------
# Races
# ---------------------------------------------------------------------------


def test_concurrent_replay_of_one_key_dispatches_once(tmp_path):
    """Two simultaneous callers with the same key produce one provider mutation."""
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:concurrent"
    barrier = threading.Barrier(2, timeout=60)
    outcomes: list[str] = []
    lock = threading.Lock()

    def call() -> None:
        try:
            with agent_client(server.base_url) as client:
                barrier.wait()
                client.github.execute(case.build(), idempotency_key=key)
            outcome = "ok"
        except Exception as exc:  # pylint: disable=broad-exception-caught
            outcome = type(exc).__name__
        with lock:
            outcomes.append(outcome)

    try:
        workers = [threading.Thread(target=call) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(120)
            assert not worker.is_alive()
    finally:
        server.shutdown()

    assert len(outcomes) == 2, outcomes
    assert_provider_mutations(server.store, case, 1)
    connection = open_db(server.db_path)
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    finally:
        connection.close()


def test_concurrent_reconcilers_have_one_winner_and_one_resolution(tmp_path):
    """Two sweeps over the same UNKNOWN row resolve it exactly once."""
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:reconciler-race"
    try:
        _induce_unknown(server, case, key, applied=True)
    finally:
        server.shutdown()

    barrier = threading.Barrier(2, timeout=60)
    results: list[dict] = []
    lock = threading.Lock()

    def sweep() -> None:
        connection = open_db(server.db_path)
        try:
            reconciler = _reconciler(connection, server.provider_root)
            barrier.wait()
            outcome = reconciler.run_once().as_dict()
        except Exception as exc:  # pylint: disable=broad-exception-caught
            outcome = {"exception": type(exc).__name__}
        finally:
            connection.close()
        with lock:
            results.append(outcome)

    workers = [threading.Thread(target=sweep) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(120)
        assert not worker.is_alive()

    assert len(results) == 2, results
    assert sum(item.get("evidence_resolved", 0) for item in results) == 1, results
    connection = open_db(server.db_path)
    try:
        assert ledger_row(connection, key)["status"] == "succeeded"
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_log "
            "WHERE event_type = 'operation_ledger_responded'",
        ).fetchone()[0] == 1
    finally:
        connection.close()
    assert_provider_mutations(server.store, case, 1)


def test_operator_cannot_overwrite_an_automatically_resolved_result(tmp_path):
    """Once recovery is terminal, an operator resolution cannot change it."""
    case = CASES[_CREATE_PR]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:operator-race"
    try:
        _induce_unknown(server, case, key, applied=True)
        with operator_client(server.base_url) as operator:
            pending = [
                item for item in operator.recovery.list(status="unknown")
                if item.operation == "github.create_pull_request"
            ]
            assert len(pending) == 1, pending
            operation_ref = pending[0].operation_ref
            observation = operator.recovery.observe_evidence(operation_ref)

        connection = open_db(server.db_path)
        try:
            assert _reconciler(
                connection, server.provider_root
            ).run_once().evidence_resolved == 1
            resolved_evidence = evidence(ledger_row(connection, key))
        finally:
            connection.close()

        with operator_client(server.base_url) as operator:
            with pytest.raises(VoscusError):
                operator.recovery.resolve(
                    operation_ref, outcome="failed",
                    reason="operator attempts to overwrite a terminal result",
                    evidence=observation.evidence,
                    idempotency_key=f"{key}-overwrite",
                )
    finally:
        server.shutdown()

    connection = open_db(server.db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "succeeded", dict(row)
        assert evidence(row) == resolved_evidence
    finally:
        connection.close()
    assert_provider_mutations(server.store, case, 1)


# ---------------------------------------------------------------------------
# Blocked and pre-dispatch refusals never touch the provider
# ---------------------------------------------------------------------------


def test_policy_blocked_mutation_makes_zero_provider_mutations(tmp_path):
    """A hard-blocked deletion is refused with no provider mutation at all."""
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state("github.delete_branch"))
    key = "contract:blocked"
    try:
        with agent_client(server.base_url) as client:
            result = client.github.execute(
                DeleteBranch(
                    owner=OWNER, repository=REPOSITORY,
                    branch=PROTECTED_BRANCH, expected_sha="a" * 40,
                ),
                idempotency_key=key,
            )
        assert result.forwarded is False, result
        assert result.not_forwarded_reason == "blocked_by_policy", result
        assert result.execution_id is None, result
    finally:
        server.shutdown()

    assert server.store.mutations() == []
    connection = open_db(server.db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "blocked", dict(row)
        assert row["execution_id"] is None, dict(row)
        assert PROTECTED_BRANCH in server.store.load()["branches"]
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# The two post-dispatch reason literals the matrix does not induce
# ---------------------------------------------------------------------------


class _InterruptAfterDispatch(FakeTransport):
    """Model a process signal arriving after the mutation was sent."""

    class Interrupt(BaseException):
        """Not an ``Exception`` — the gateway must still quarantine."""

    def send(self, request):
        if request.method != "GET":
            super().send(request)
            raise self.Interrupt("interrupted after dispatch")
        return super().send(request)


def _direct_request() -> CreatePullRequest:
    return CreatePullRequest(
        owner="octocat", repository="hello-world", title="reason literal",
        head="feature", base="dev",
    )


def test_executor_interruption_after_dispatch_records_its_own_reason(tmp_path):
    """A BaseException after dispatch quarantines with the interrupted reason."""
    connection = new_conn(str(tmp_path / "interrupted.db"))
    try:
        gateway = make_gateway(connection, _InterruptAfterDispatch())
        with pytest.raises(_InterruptAfterDispatch.Interrupt):
            gateway.execute(
                _direct_request(), actor=ACTOR, idempotency_key="reason-interrupted",
            )
        row = connection.execute(
            "SELECT status, external_state_evidence_json "
            "FROM github_gateway_requests",
        ).fetchone()
        assert row[0] == "unknown", row
        assert evidence({"external_state_evidence_json": row[1]})["reason"] == (
            "github_executor_interrupted_after_dispatch"
        )
    finally:
        connection.close()


class _FenceDuringDispatch(FakeTransport):
    """Steal execution ownership while the provider call is in flight."""

    def __init__(self, connection) -> None:
        super().__init__()
        self._connection = connection

    def send(self, request):
        if request.method != "GET":
            with self._connection:
                self._connection.execute(
                    "UPDATE executions SET fencing_token = fencing_token + 1 "
                    "WHERE status = 'executing'"
                )
            # Outlast one heartbeat interval so the renewal actually observes
            # that it no longer owns the execution.
            time.sleep(1.2)
        return super().send(request)


def test_lost_heartbeat_ownership_records_its_own_reason(tmp_path):
    """Losing the lease mid-dispatch quarantines with the heartbeat reason."""
    connection = new_conn(str(tmp_path / "fenced.db"))
    try:
        transport = _FenceDuringDispatch(connection).route(
            "POST", "/pulls", 201, pr_json(number=9, base="dev"),
        )
        gateway = make_gateway(
            connection, transport, heartbeat_interval_seconds=0.15,
            heartbeat_lease_seconds=1,
        )
        with pytest.raises(GitHubGatewayError):
            gateway.execute(
                _direct_request(), actor=ACTOR, idempotency_key="reason-heartbeat",
            )
        row = connection.execute(
            "SELECT status, external_state_evidence_json "
            "FROM github_gateway_requests",
        ).fetchone()
        assert row[0] == "unknown", row
        assert evidence({"external_state_evidence_json": row[1]})["reason"] == (
            "github_heartbeat_failed_after_dispatch"
        )
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Surface drift
# ---------------------------------------------------------------------------


def test_matrix_enumerates_the_whole_gateway_mutation_surface():
    """The matrix and the operation enum are the same seven operations."""
    assert {f"github.{item.value}" for item in GitHubOperation} == set(
        GITHUB_CRASH_OPERATIONS
    )
    assert len(GITHUB_CRASH_OPERATIONS) == 7
    assert len(GITHUB_CRASH_WINDOWS) == 4


@pytest.mark.parametrize("operation", GITHUB_CRASH_OPERATIONS)
def test_every_operation_has_a_recovery_handler(operation: str):
    """Behavioural drift guard for the verifier's private handler table.

    The verifier keys its handlers on raw strings inside ``inspect``, so a new
    operation added to the enum would silently get no handler and stay UNKNOWN
    forever rather than failing loudly. Importing that table is impossible, so
    the guard is behavioural: every operation must yield an observation attempt
    rather than the ``None`` an unknown operation produces.
    """
    verifier = GitHubEvidenceVerifier(
        GitHubClient(GitHubCredential.for_test(), FakeTransport(), make_config()),
        make_config(),
    )
    unsupported = verifier.inspect({
        "ledger_source": "github", "repository": "octocat/hello-world",
        "operation": "github.not_a_real_operation", "desired_state": {},
        "external_correlation_id": None,
    })
    assert unsupported is None, "sanity: an unknown operation yields no handler"

    enum = operation_enum(operation)
    desired, correlation = _minimal_desired_state(enum)
    calls_before = len(verifier._client._transport.calls)  # pylint: disable=protected-access
    try:
        verifier.inspect({
            "ledger_source": "github", "repository": "octocat/hello-world",
            "operation": f"github.{enum.value}",
            "desired_state": desired,
            "external_correlation_id": correlation,
        })
    except GitHubGatewayError:
        # What this guard proves is that a handler exists and reaches the
        # provider. The canned transport has no matching state, so an
        # inconclusive or upstream outcome is expected and irrelevant here.
        pass
    calls_after = len(verifier._client._transport.calls)  # pylint: disable=protected-access
    assert calls_after > calls_before, (
        f"{operation} has no recovery handler: inspect() issued no provider read"
    )


_WORKFLOW_CORRELATION = "vc_" + "0" * 64


def _minimal_desired_state(enum: GitHubOperation) -> tuple[dict, str | None]:
    """The smallest desired state that reaches each handler's provider read.

    Workflow dispatch needs its server-owned correlation before it will read
    anything at all — that refusal is the contract, not an accident.
    """
    correlation = (
        f"workflow-correlation:{_WORKFLOW_CORRELATION}"
        if enum is GitHubOperation.TRIGGER_WORKFLOW else None
    )
    return {
        GitHubOperation.CREATE_PULL_REQUEST: {
            "head": "feature", "base": "dev", "preflight_open_match_count": 0,
        },
        GitHubOperation.UPDATE_PULL_REQUEST: {"pull_number": 1, "state": "open"},
        GitHubOperation.MERGE_PULL_REQUEST: {
            "pull_number": 1, "expected_head_sha": "a" * 40,
        },
        GitHubOperation.DELETE_BRANCH: {
            "branch": "feature", "expected_sha": "a" * 40,
        },
        GitHubOperation.UPDATE_REPOSITORY_CONTENT: {
            "path": "docs/notes.md", "branch": "dev", "content_sha256": "b" * 64,
        },
        GitHubOperation.CREATE_RELEASE: {
            "tag_name": "rel-1", "target_commitish": "main",
            "draft": False, "prerelease": False,
        },
        GitHubOperation.TRIGGER_WORKFLOW: {
            "workflow_id": "ci.yml", "ref": "dev",
            "workflow_correlation_id": _WORKFLOW_CORRELATION,
        },
    }[enum], correlation


@pytest.mark.parametrize("operation", GITHUB_CRASH_OPERATIONS)
def test_every_operation_is_accepted_by_the_authenticated_route(tmp_path, operation):
    """Behavioural drift guard for the route's private builder table."""
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(operation))
    try:
        with agent_client(server.base_url) as client:
            result = client.github.execute(
                CASES[operation].build(), idempotency_key=f"route:{operation}",
            )
        assert result.operation == operation.removeprefix("github.")
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # An escalating operation legitimately pauses; being rejected as an
        # unsupported operation is what this guard exists to catch.
        assert "unsupported_operation" not in str(exc), exc
        assert getattr(exc, "code", "") in {"approval_pending"}, exc
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# The matrix must stay mandatory
# ---------------------------------------------------------------------------


_SKIP_NAMES = frozenset({"skip", "skipif", "xfail", "importorskip"})


@pytest.mark.parametrize("relative", GITHUB_CRASH_CONTRACT_SOURCES)
def test_matrix_sources_contain_no_skip_or_xfail(relative: str):
    """The 28 cells are mandatory: nothing in them may skip or xfail.

    JUnit cannot distinguish a non-strict xpass from an ordinary pass, so the
    manifest alone cannot catch one. The three defences are ``xfail_strict`` on
    the run, the manifest's rejection of skips, and this structural check over
    the matrix *and its harness* — a ``pytest.param(..., marks=pytest.mark.skip)``
    hidden in the case registry would otherwise drop a cell silently. Parsed with
    ``ast`` rather than scanned as text so comments and docstrings cannot
    produce a false positive and a rename cannot evade it.
    """
    tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in _SKIP_NAMES:
            raise AssertionError(f"{relative} references pytest.{node.attr}")
        if isinstance(node, ast.Name) and node.id in _SKIP_NAMES:
            raise AssertionError(f"{relative} references {node.id}")


# ---------------------------------------------------------------------------
# Known gap: automatic reconciliation cannot see scoped work
# ---------------------------------------------------------------------------


def test_project_scoped_unknown_is_invisible_to_automatic_reconciliation(tmp_path):
    """Pin a real defect found by this matrix, so it cannot change unnoticed.

    ``GitHubAutomaticRecovery.due_candidates`` compares
    ``github_gateway_requests.project_id`` — a project SCOPE string — with
    ``executions.project_id`` / ``actions.project_id``, which hold a canonical
    lifecycle project UUID. Those namespaces are never equal, so any
    project-scoped or lifecycle-linked GitHub UNKNOWN row is never selected and
    automatic reconciliation is unreachable outside the unscoped configuration.
    That is why the 28 cells run on the default scope.

    This test asserts the CURRENT behaviour, not the desired behaviour. When the
    selection query is fixed, this test must be replaced by one asserting the
    scoped row IS resolved. See the Gate 3 findings in
    reports/gates-1-3-remediation-checklist.md.
    """
    case = CASES[_CREATE_PR]
    project = "scoped-recovery-project"
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CREATE_PR))
    key = "contract:scoped"
    try:
        life = start_lifecycle(server.base_url, project, key_prefix=key)
        server.store.update(lose_response=True)
        with pytest.raises(VoscusError):
            with agent_client(server.base_url, project) as client:
                client.github.execute(
                    case.build(), idempotency_key=key,
                    session_id=life.session_id, run_id=life.run_id,
                )
        server.store.update(lose_response=False)
    finally:
        server.shutdown()

    connection = open_db(server.db_path)
    try:
        row = ledger_row(connection, key)
        assert row["status"] == "unknown", dict(row)
        execution = connection.execute(
            "SELECT project_id FROM executions WHERE execution_id = ?",
            (row["execution_id"],),
        ).fetchone()
        # The two namespaces, side by side.
        assert row["project_id"] == project
        assert execution["project_id"] != project
        assert execution["project_id"] != DEFAULT_PROJECT_SCOPE

        result = _reconciler(connection, server.provider_root).run_once()
        assert result.evidence_scanned == 0, (
            "scoped automatic reconciliation started working — update this test "
            "and the Gate 3 findings"
        )
        assert ledger_row(connection, key)["status"] == "unknown"
    finally:
        connection.close()
