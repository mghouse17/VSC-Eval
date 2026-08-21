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
import dataclasses
import json
import shutil
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from scripts.release_evidence_manifest import (
    GITHUB_CRASH_CONTRACT_SOURCES,
    GITHUB_CRASH_OPERATIONS,
    GITHUB_CRASH_WINDOWS,
)
from tests.hierarchy_support import legacy_hierarchy_writes
from tests.github_crash_matrix_support import (
    AGENT_NAME,
    CASES,
    DEFAULT_PROJECT_SCOPE,
    OWNER,
    PROTECTED_BRANCH,
    REPOSITORY,
    ROOT,
    CONTENT_PATH,
    FileBackedGitHubProvider,
    ProviderStore,
    WORKING_BRANCH,
    agent_client,
    assert_execution_linked,
    assert_linkage,
    assert_provider_mutations,
    assert_recovery_reads_are_get_only,
    build_recovery_verifier,
    evidence,
    execution_row,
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
from voscus.github_gateway import idempotency as github_ledger
from voscus.github_gateway.automatic_recovery import GitHubAutomaticRecovery
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import GitHubGatewayError
from voscus.github_gateway.models import GitHubOperation
from voscus.github_gateway.recovery import (
    ATTRIBUTION_CLASSES,
    ATTRIBUTION_CORRELATED,
    GitHubEvidenceVerifier,
)
from voscus.reconcile import Reconciler
from voscus_sdk.exceptions import VoscusError
from voscus_sdk.models.github import DeleteBranch

pytestmark = pytest.mark.integration

_CREATE_PR = "github.create_pull_request"
# Automatic resolution requires attribution, which only a server-owned
# correlation supplies. Content update is the correlated operation these
# tests use whenever the point is that the sweep DOES resolve something.
_CONTENT = "github.update_repository_content"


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
    case = CASES[_CONTENT]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CONTENT))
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
    case = CASES[_CONTENT]
    server = start_in_thread(tmp_path)
    server.store.seed(seed_state(_CONTENT))
    key = "contract:operator-race"
    try:
        _induce_unknown(server, case, key, applied=True)
        with operator_client(server.base_url) as operator:
            pending = [
                item for item in operator.recovery.list(status="unknown")
                if item.operation == _CONTENT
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


def test_the_provider_separates_list_and_detail_commit_shapes(tmp_path):
    """The fake must not answer more generously than GitHub does.

    A list-commits response carries the sha, the commit metadata and the parents;
    only the per-commit detail endpoint carries ``files``. When this harness
    served the detail object from both endpoints, a verifier that read
    changed-file evidence out of a list item looked correct here and would have
    failed against real GitHub every time — attributing nothing and leaving every
    lost-response content update UNKNOWN forever.
    """
    store = ProviderStore(tmp_path / "provider")
    store.seed(seed_state(_CONTENT))
    client = GitHubClient(
        GitHubCredential.for_test(), FileBackedGitHubProvider(store), make_config(),
    )

    listed = client.list_commits(
        OWNER, REPOSITORY, sha=WORKING_BRANCH, path=CONTENT_PATH, per_page=20,
    ).json
    assert isinstance(listed, list) and listed, listed
    candidate = listed[0]
    assert "files" not in candidate, candidate
    assert "stats" not in candidate, candidate
    assert candidate["sha"] and candidate["commit"]["message"] is not None

    detail = client.get_commit(OWNER, REPOSITORY, candidate["sha"]).json
    assert detail["sha"] == candidate["sha"]
    assert [item["filename"] for item in detail["files"]], detail


def test_only_correlated_operations_may_resolve_automatically():
    """The gate is a property of the evidence, not a list of operations.

    Automatic resolution is permitted exactly when a server-owned correlation
    ties the observed state to this operation. Anything else describes state a
    third party could equally have produced. Adding an operation, or upgrading
    one, must move both facts together or this fails.
    """
    for operation, case in CASES.items():
        assert case.attribution in ATTRIBUTION_CLASSES, operation
        assert case.resolves_automatically is (
            case.attribution == ATTRIBUTION_CORRELATED
        ), operation
    correlated = {
        operation for operation, case in CASES.items()
        if case.resolves_automatically
    }
    assert correlated == {_CONTENT, "github.trigger_workflow"}, correlated


def test_the_safe_descriptor_contract_agrees_across_all_four_encodings():
    """One shape, four places that must change together.

    The descriptor is produced by the verifier, validated by the automatic
    consumer, re-validated at the operator route, and parsed again by the SDK.
    Drift between any two of them breaks recovery on one path while leaving the
    others working, which is the hardest kind of failure to notice.
    """
    expected = {"source", "reference", "observed_at", "digest", "attribution"}
    verifier_source = (ROOT / "src/voscus/github_gateway/recovery.py").read_text(
        encoding="utf-8",
    )
    for relative in (
        "src/voscus/github_gateway/automatic_recovery.py",
        "src/voscus/routes/recovery.py",
        "src/voscus_sdk/models/recovery.py",
    ):
        text = (ROOT / relative).read_text(encoding="utf-8")
        for field in expected:
            assert f'"{field}"' in text, (relative, field)
    for field in expected - {"source"}:
        assert field in verifier_source, field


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
_CONTENT_CORRELATION = "vc_" + "1" * 64


def _minimal_desired_state(enum: GitHubOperation) -> tuple[dict, str | None]:
    """The smallest desired state that reaches each handler's provider read.

    The two correlated operations need their server-owned token before they will
    read anything at all — that refusal is the contract, not an accident. Update
    pull request likewise refuses without the head it observed, rather than
    falling back to comparing fields alone.
    """
    correlation = {
        GitHubOperation.TRIGGER_WORKFLOW:
            f"workflow-correlation:{_WORKFLOW_CORRELATION}",
        GitHubOperation.UPDATE_REPOSITORY_CONTENT:
            f"content-correlation:{_CONTENT_CORRELATION}",
    }.get(enum)
    return {
        GitHubOperation.CREATE_PULL_REQUEST: {
            "head": "feature", "base": "dev", "preflight_open_match_count": 0,
        },
        GitHubOperation.UPDATE_PULL_REQUEST: {
            "pull_number": 1, "state": "open", "expected_head_sha": "a" * 40,
        },
        GitHubOperation.MERGE_PULL_REQUEST: {
            "pull_number": 1, "expected_head_sha": "a" * 40,
        },
        GitHubOperation.DELETE_BRANCH: {
            "branch": "feature", "expected_sha": "a" * 40,
        },
        GitHubOperation.UPDATE_REPOSITORY_CONTENT: {
            "path": "docs/notes.md", "branch": "dev", "content_sha256": "b" * 64,
            "message_sha256": "c" * 64,
            "content_correlation_id": _CONTENT_CORRELATION,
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
# Scoped, lifecycle-linked automatic reconciliation
# ---------------------------------------------------------------------------
#
# ``due_candidates`` selects on a compatible-namespace invariant: the gateway
# ledger's ``project_id`` is an authenticated project SCOPE string, while the
# execution, action, session and run all carry a canonical lifecycle project
# UUID. The two are bridged by ``api_project_scopes``. These tests build the row
# under test through the real Flask/SDK path — never by seeding rows with
# artificially matching project values — then prove one positive case and, for
# each linkage predicate, exactly one negative that differs in a single column.

_SCOPED_PROJECT = "scoped-recovery-project"
_OTHER_PROJECT = "other-recovery-project"
_SCOPED_KEY = "contract:scoped"


@dataclass(frozen=True)
class _ScopedUnknown:
    """A real scoped, lifecycle-linked GitHub UNKNOWN row, ready to copy."""

    root: Path
    ledger_scope: str
    lifecycle_project: str
    other_project: str
    other_session: str
    other_run: str
    action_id: str
    execution_id: str
    session_id: str
    run_id: str


@pytest.fixture(scope="module")
def scoped_unknown(tmp_path_factory) -> _ScopedUnknown:
    """Produce the scoped UNKNOWN database once; each test mutates a copy.

    Module scoped purely for cost: every case below needs the same real row, and
    driving a live server, a lifecycle and a failed dispatch per case would pay
    for it a dozen times over. Nothing mutates this copy — :func:`_working_copy`
    hands each test its own.
    """
    root = tmp_path_factory.mktemp("scoped-unknown")
    # A correlated operation, so the positive case can prove the sweep resolves
    # a scoped row rather than merely selecting it.
    case = CASES[_CONTENT]
    server = start_in_thread(root)
    server.store.seed(seed_state(_CONTENT))
    try:
        life = start_lifecycle(
            server.base_url, _SCOPED_PROJECT, key_prefix=_SCOPED_KEY,
            db_path=server.db_path,
        )
        other = start_lifecycle(
            server.base_url, _OTHER_PROJECT, key_prefix=f"{_SCOPED_KEY}-other",
            db_path=server.db_path,
        )
        server.store.update(lose_response=True)
        with pytest.raises(VoscusError):
            with agent_client(server.base_url, _SCOPED_PROJECT) as client:
                client.github.execute(
                    case.build(), idempotency_key=_SCOPED_KEY,
                    session_id=life.session_id, run_id=life.run_id,
                )
        server.store.update(lose_response=False)
    finally:
        server.shutdown()

    connection = open_db(server.db_path)
    try:
        row = ledger_row(connection, _SCOPED_KEY)
        assert row is not None and row["status"] == "unknown", dict(row or {})
        execution = execution_row(connection, row["execution_id"])
        other_project = connection.execute(
            "SELECT project_id FROM api_project_scopes WHERE project_scope = ?",
            (_OTHER_PROJECT,),
        ).fetchone()["project_id"]
        return _ScopedUnknown(
            root=root,
            ledger_scope=row["project_id"],
            lifecycle_project=execution["project_id"],
            other_project=other_project,
            other_session=other.session_id,
            other_run=other.run_id,
            action_id=row["action_id"],
            execution_id=row["execution_id"],
            session_id=execution["session_id"],
            run_id=execution["run_id"],
        )
    finally:
        connection.close()


def _working_copy(fixture: _ScopedUnknown, tmp_path: Path) -> tuple[Path, Path]:
    """A private copy of the prepared database and provider state."""
    destination = tmp_path / "scoped"
    shutil.copytree(fixture.root, destination)
    return destination / "crash-matrix.db", destination / "provider"


def test_the_two_project_namespaces_are_genuinely_distinct(scoped_unknown, tmp_path):
    """Guard the premise: a 'fix' that normalised one namespace into the other
    would make every test below pass while destroying the distinction they exist
    to protect. The gateway ledger holds the scope string; the execution, action,
    session and run hold the lifecycle UUID; ``api_project_scopes`` bridges them.
    """
    assert scoped_unknown.ledger_scope == _SCOPED_PROJECT
    assert scoped_unknown.lifecycle_project != _SCOPED_PROJECT
    assert scoped_unknown.lifecycle_project != DEFAULT_PROJECT_SCOPE
    assert scoped_unknown.other_project != scoped_unknown.lifecycle_project

    db_path, _ = _working_copy(scoped_unknown, tmp_path)
    connection = open_db(db_path)
    try:
        bridge = connection.execute(
            "SELECT project_id FROM api_project_scopes "
            "WHERE agent_id = ? AND project_scope = ?",
            (AGENT_NAME, _SCOPED_PROJECT),
        ).fetchone()
        assert bridge["project_id"] == scoped_unknown.lifecycle_project
        for table in ("actions", "sessions", "runs"):
            linked = connection.execute(
                f"SELECT project_id FROM {table} WHERE project_id = ?",
                (scoped_unknown.lifecycle_project,),
            ).fetchall()
            assert linked, table
    finally:
        connection.close()


def test_project_scoped_unknown_is_automatically_reconciled(scoped_unknown, tmp_path):
    """The Gate 3.3 regression: scoped, lifecycle-linked UNKNOWN work is now
    selected by the scheduled sweep and resolved from read-only evidence.

    This replaces a test that pinned the opposite behaviour. The row is created
    by a real authenticated SDK call through the real gateway with a real session
    and run, so the scope and the lifecycle UUID genuinely differ — the exact
    configuration the sweep could never see.
    """
    db_path, provider_root = _working_copy(scoped_unknown, tmp_path)
    store = ProviderStore(provider_root)
    reads_from = len(store.calls())
    connection = open_db(db_path)
    try:
        result = _reconciler(connection, provider_root).run_once()
        assert result.evidence_scanned == 1, result
        assert result.evidence_resolved == 1, result
        assert not result.errors, result.errors

        row = ledger_row(connection, _SCOPED_KEY)
        assert row["status"] == "succeeded", dict(row)
        assert row["project_id"] == _SCOPED_PROJECT, dict(row)
        resolved = evidence(row)
        assert resolved["reconciliation_mode"] == "automatic", resolved
        assert resolved["source"] == "github_api", resolved
        # Recovery attests the outcome; it never fabricates the lost response.
        assert row["safe_result_json"] is None, dict(row)

        execution = execution_row(connection, row["execution_id"])
        assert execution["status"] == "succeeded", dict(execution)
        assert execution["project_id"] == scoped_unknown.lifecycle_project
        assert_execution_linked(connection, row, CASES[_CONTENT])
        assert_linkage(
            row, CASES[_CONTENT], project_id=_SCOPED_PROJECT,
            expect_correlation=True,
        )

        audit = connection.execute(
            "SELECT actor_type, actor_id, metadata_json FROM audit_log "
            "WHERE event_type = 'operation_ledger_responded'",
        ).fetchall()
        assert len(audit) == 1, audit
        assert (audit[0]["actor_type"], audit[0]["actor_id"]) == (
            "system", "voscus-reconciler",
        )
        metadata = json.loads(audit[0]["metadata_json"])
        assert metadata["reconciliation_mode"] == "automatic", metadata
        assert metadata["project_scope"] == _SCOPED_PROJECT, metadata
    finally:
        connection.close()

    # Read-only and bounded, and the mutation was never repeated.
    assert_recovery_reads_are_get_only(store, since=reads_from)
    assert_provider_mutations(store, CASES[_CONTENT], 1)


def test_scoped_selection_returns_exactly_one_row(scoped_unknown, tmp_path):
    """Three ``LEFT JOIN``s could fan out and the batch ``LIMIT`` would then
    silently truncate real work, so the one-row property is asserted, not assumed.
    """
    db_path, provider_root = _working_copy(scoped_unknown, tmp_path)
    connection = open_db(db_path)
    try:
        recovery = GitHubAutomaticRecovery(
            connection, build_recovery_verifier(provider_root),
            retry_interval_seconds=0,
        )
        rows = recovery.due_candidates(now=datetime.now(UTC), limit=100)
        assert len(rows) == 1, rows
        assert rows[0].idempotency_key == _SCOPED_KEY
    finally:
        connection.close()


def test_selected_row_matches_the_stored_ledger_row_field_for_field(
    scoped_unknown, tmp_path,
):
    """``due_candidates`` builds ``LedgerRow(*row)`` positionally, so its SELECT
    column order is load-bearing. Compare against the canonical loader.
    """
    db_path, provider_root = _working_copy(scoped_unknown, tmp_path)
    connection = open_db(db_path)
    try:
        recovery = GitHubAutomaticRecovery(
            connection, build_recovery_verifier(provider_root),
            retry_interval_seconds=0,
        )
        selected = recovery.due_candidates(now=datetime.now(UTC), limit=10)[0]
        stored = github_ledger.load(
            connection,
            github_ledger.LedgerIdentity(
                selected.principal_id, selected.project_id, selected.idempotency_key,
            ),
        )
        assert stored is not None
        assert dataclasses.asdict(selected) == dataclasses.asdict(stored)
    finally:
        connection.close()


def _decoy_action(connection: sqlite3.Connection, agent_id: str) -> str:
    """An unrelated action row, so a mislink can point somewhere valid."""
    action_id = str(uuid4())
    connection.execute(
        "INSERT INTO actions (action_id, timestamp, agent_id, action_type, "
        "target_system, target_resource, payload_json) "
        "VALUES (?, CURRENT_TIMESTAMP, ?, 'github', 'github', 'decoy', '{}')",
        (action_id, agent_id),
    )
    return action_id


def _mutate_ledger_scope_is_a_uuid(conn, fixture):
    """The migration-024 legacy shape: a lifecycle UUID in the SCOPE column.

    ``024_github_gateway_scope.sql`` backfilled the new scope column from the
    UUID namespace, so a migrated database can hold rows like this. They matched
    the old predicate by coincidence and are deliberately excluded now — no
    bridge row is ever keyed by a UUID. The lifecycle references are cleared to
    match the pre-026 shape, so the only reason for exclusion is the bridge.
    """
    conn.execute(
        "UPDATE github_gateway_requests SET project_id = ? WHERE idempotency_key = ?",
        (fixture.lifecycle_project, _SCOPED_KEY),
    )
    for table in ("executions", "actions"):
        conn.execute(
            f"UPDATE {table} SET session_id = NULL, run_id = NULL "
            f"WHERE {'execution_id' if table == 'executions' else 'action_id'} = ?",
            (fixture.execution_id if table == "executions" else fixture.action_id,),
        )


def _mutate_cross_project(conn, fixture):
    """Every lifecycle row consistently in another project than the scope maps to."""
    conn.execute(
        "UPDATE executions SET project_id = ? WHERE execution_id = ?",
        (fixture.other_project, fixture.execution_id),
    )
    conn.execute(
        "UPDATE actions SET project_id = ? WHERE action_id = ?",
        (fixture.other_project, fixture.action_id),
    )
    conn.execute(
        "UPDATE sessions SET project_id = ? WHERE session_id = ?",
        (fixture.other_project, fixture.session_id),
    )
    conn.execute(
        "UPDATE runs SET project_id = ? WHERE run_id = ?",
        (fixture.other_project, fixture.run_id),
    )


def _repoint_execution_action(conn, fixture):
    """Point a live execution at a different action, past the 030 guard.

    Migration 030 makes an execution's action/decision/approval immutable once
    it leaves PENDING, so this corruption can no longer be written through
    ordinary SQL — which is the point of that trigger. The guard is dropped for
    this one rewrite deliberately: the property under test here is that the
    RECOVERY READER refuses a broken link, and that must still hold for a
    corrupt row that arrived some other way (a restored backup, a direct file
    edit, or a database predating the trigger).
    """
    conn.execute("DROP TRIGGER IF EXISTS executions_binding_is_immutable_after_pending")
    conn.execute(
        "UPDATE executions SET action_id = ? WHERE execution_id = ?",
        (_decoy_action(conn, AGENT_NAME), fixture.execution_id),
    )


def _mutate_execution_project_null_with_lifecycle(conn, fixture):
    """The case a bare ``e.project_id IS p.project_id`` would wrongly admit.

    With both project columns NULL, ``NULL IS NULL`` is true, so a single
    disjunction would select this row despite its populated session and run.
    """
    conn.execute(
        "UPDATE executions SET project_id = NULL WHERE execution_id = ?",
        (fixture.execution_id,),
    )
    conn.execute(
        "UPDATE actions SET project_id = NULL WHERE action_id = ?",
        (fixture.action_id,),
    )


_NEGATIVES = {
    "ledger scope is an unbridged uuid": _mutate_ledger_scope_is_a_uuid,
    "lifecycle rows are in another project": _mutate_cross_project,
    "execution project is null but lifecycle is set":
        _mutate_execution_project_null_with_lifecycle,
    "action project differs from execution": lambda conn, f: conn.execute(
        "UPDATE actions SET project_id = ? WHERE action_id = ?",
        (f.other_project, f.action_id),
    ),
    "action session differs from execution": lambda conn, f: conn.execute(
        "UPDATE actions SET session_id = ? WHERE action_id = ?",
        (f.other_session, f.action_id),
    ),
    "action run differs from execution": lambda conn, f: conn.execute(
        "UPDATE actions SET run_id = ? WHERE action_id = ?",
        (f.other_run, f.action_id),
    ),
    "action has no session but execution does": lambda conn, f: conn.execute(
        "UPDATE actions SET session_id = NULL WHERE action_id = ?", (f.action_id,),
    ),
    "execution has no session but action does": lambda conn, f: conn.execute(
        "UPDATE executions SET session_id = NULL WHERE execution_id = ?",
        (f.execution_id,),
    ),
    "action has no run but execution does": lambda conn, f: conn.execute(
        "UPDATE actions SET run_id = NULL WHERE action_id = ?", (f.action_id,),
    ),
    "action belongs to another principal": lambda conn, f: conn.execute(
        "UPDATE actions SET agent_id = 'someone-else' WHERE action_id = ?",
        (f.action_id,),
    ),
    "execution points at another action": (
        lambda conn, f: _repoint_execution_action(conn, f)
    ),
    "session project differs from execution": lambda conn, f: conn.execute(
        "UPDATE sessions SET project_id = ? WHERE session_id = ?",
        (f.other_project, f.session_id),
    ),
    "session is owned by another principal": lambda conn, f: conn.execute(
        "UPDATE sessions SET owner_agent_id = 'someone-else' WHERE session_id = ?",
        (f.session_id,),
    ),
    "session was opened under another scope": lambda conn, f: conn.execute(
        "UPDATE sessions SET project_scope = 'unrelated-scope' WHERE session_id = ?",
        (f.session_id,),
    ),
    "run belongs to another session": lambda conn, f: conn.execute(
        "UPDATE runs SET session_id = ? WHERE run_id = ?",
        (f.other_session, f.run_id),
    ),
    "run is owned by another principal": lambda conn, f: conn.execute(
        "UPDATE runs SET owner_agent_id = 'someone-else' WHERE run_id = ?",
        (f.run_id,),
    ),
    "run was opened under another scope": lambda conn, f: conn.execute(
        "UPDATE runs SET project_scope = 'unrelated-scope' WHERE run_id = ?",
        (f.run_id,),
    ),
    "execution is no longer unknown": lambda conn, f: conn.execute(
        "UPDATE executions SET status = 'succeeded' WHERE execution_id = ?",
        (f.execution_id,),
    ),
}


@pytest.mark.parametrize("description", sorted(_NEGATIVES))
def test_one_broken_link_makes_the_scoped_row_ineligible(
    scoped_unknown, tmp_path, description,
):
    """Each case starts from the real scoped row and changes exactly one thing.

    Mutating a single column of a genuine row — rather than assembling a
    synthetic one — keeps the reason for exclusion unambiguous: the row was
    eligible a moment ago, and this is the only difference.
    """
    db_path, provider_root = _working_copy(scoped_unknown, tmp_path)
    store = ProviderStore(provider_root)
    calls_before = len(store.calls())
    connection = open_db(db_path)
    try:
        # Migration 033 makes most of these shapes unwritable. The claim under
        # test is unchanged and still worth proving: IF such a row exists — from
        # a pre-033 database or out-of-band damage — the reconciler must refuse
        # it. The write guard and the read guard are independent defenses, so
        # blocking the write must not silently retire the read one.
        with legacy_hierarchy_writes(connection):
            with connection:
                _NEGATIVES[description](connection, scoped_unknown)

        result = _reconciler(connection, provider_root).run_once()
        assert result.evidence_scanned == 0, (description, result)
        assert ledger_row(connection, _SCOPED_KEY)["status"] == "unknown"
    finally:
        connection.close()
    assert len(store.calls()) == calls_before, description


def test_a_scoped_row_inside_its_retry_interval_is_not_yet_due(
    scoped_unknown, tmp_path,
):
    """Backoff still applies to scoped rows: eligibility is not the same as due."""
    db_path, provider_root = _working_copy(scoped_unknown, tmp_path)
    connection = open_db(db_path)
    try:
        with connection:
            connection.execute(
                "UPDATE executions SET last_reconciliation_attempt_at = ? "
                "WHERE execution_id = ?",
                (
                    datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
                    scoped_unknown.execution_id,
                ),
            )
        held = Reconciler(
            connection,
            evidence_verifier=build_recovery_verifier(provider_root),
            evidence_retry_interval_seconds=3600,
        ).run_once()
        assert held.evidence_scanned == 0, held
        assert ledger_row(connection, _SCOPED_KEY)["status"] == "unknown"

        # The same row, once the interval has elapsed.
        due = _reconciler(connection, provider_root).run_once()
        assert due.evidence_scanned == 1, due
        assert ledger_row(connection, _SCOPED_KEY)["status"] == "succeeded"
    finally:
        connection.close()
