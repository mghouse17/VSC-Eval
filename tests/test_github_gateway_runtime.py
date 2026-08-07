"""Runtime linkage, idempotency, capability lifecycle, and R2/R4 guarantees."""

from __future__ import annotations

import json

import pytest

from voscus.agent_runtime import ApprovalPendingError
from voscus.github_gateway import idempotency
from voscus.db.audit_hash import verify_audit_chain
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway import (
    CreatePullRequest,
    DeleteBranch,
    TriggerWorkflow,
    UpdateRepositoryContent,
)
from voscus.github_gateway.authorization import AuthorizationAlreadyUsedError, CapabilityRegistry
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import (
    AuthorizationMismatchError,
    GitHubTimeoutError,
    GitHubUpstreamError,
    IdempotencyConflictError,
    PreflightStaleError,
)
from voscus.github_gateway.executor import GitHubExecutor
from voscus.github_gateway import preflight
from voscus.github_gateway.policy import policy_digest
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.transport import TransportTimeoutError
from tests.github_gateway_support import (
    ACTOR,
    FakeTransport,
    audit_metadata_blob,
    branch_json,
    event_types,
    make_config,
    make_gateway,
    make_services,
    new_conn,
    pr_json,
)

_O, _R = "octocat", "hello-world"


def _pr_transport():
    return FakeTransport().route("POST", "/pulls", 201, pr_json(number=5, base="dev"))


def test_decision_persisted_before_forward_and_linked():
    conn = new_conn()
    _db, executions = make_services(conn)
    transport = _pr_transport()
    result = make_gateway(conn, transport).execute(
        CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev"),
        actor=ACTOR, idempotency_key="k1",
    )
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    persisted = executions.get_execution(result.execution_id)
    assert persisted.status is ExecutionStatus.SUCCEEDED
    assert persisted.decision_id == result.decision_id
    assert persisted.metadata["capability_id"] == result.capability_id
    assert persisted.metadata["connector"] == "github_gateway"
    events = event_types(conn)
    assert events.index("decision_recorded") < events.index("github_gateway_forwarded")
    assert events.index("execution_recorded") < events.index("github_gateway_forwarded")
    for expected in ("github_gateway_evaluated", "github_gateway_execution_started",
                     "github_gateway_forwarded", "github_gateway_succeeded"):
        assert expected in events
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_idempotent_replay_forwards_once():
    conn = new_conn()
    transport = _pr_transport()
    gateway = make_gateway(conn, transport)
    request = CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev")
    first = gateway.execute(request, actor=ACTOR, idempotency_key="dup")
    posts_after_first = sum(1 for m, _u in transport.calls if m == "POST")
    second = gateway.execute(request, actor=ACTOR, idempotency_key="dup")
    posts_after_second = sum(1 for m, _u in transport.calls if m == "POST")
    assert posts_after_first == 1 and posts_after_second == 1  # never forwarded twice
    assert first.github_result.number == 5
    assert second.forwarded is True  # replayed stored result


def test_create_pr_is_bound_to_exact_observed_head_oid():
    conn = new_conn()
    expected = "a" * 40
    transport = (
        FakeTransport()
        .route("GET", "/branches/feat", 200, branch_json(expected))
        .route("POST", "/pulls", 201, pr_json(number=5, base="dev", head=expected))
    )
    result = make_gateway(conn, transport).execute(
        CreatePullRequest(
            owner=_O, repository=_R, title="t", head="feat", base="dev",
            expected_head_sha=expected,
        ),
        actor=ACTOR, idempotency_key="exact-head",
    )
    assert result.github_result.head_sha == expected


def test_create_pr_response_head_mismatch_is_durable_unknown_not_redispatched():
    conn = new_conn()
    expected = "a" * 40
    transport = (
        FakeTransport()
        .route("GET", "/branches/feat", 200, branch_json(expected))
        .route("POST", "/pulls", 201, pr_json(number=5, base="dev", head="b" * 40))
    )
    gateway = make_gateway(conn, transport)
    request = CreatePullRequest(
        owner=_O, repository=_R, title="t", head="feat", base="dev",
        expected_head_sha=expected,
    )
    with pytest.raises(GitHubUpstreamError):
        gateway.execute(request, actor=ACTOR, idempotency_key="wrong-response-head")
    replay = gateway.execute(
        request, actor=ACTOR, idempotency_key="wrong-response-head"
    )
    assert replay.not_forwarded_reason == "request_unknown"
    assert sum(1 for method, _url in transport.calls if method == "POST") == 1


def test_same_operation_key_is_independent_across_principals():
    conn = new_conn()
    transport = _pr_transport()
    gateway = make_gateway(conn, transport)
    request = CreatePullRequest(
        owner=_O, repository=_R, title="t", head="feat", base="dev"
    )
    gateway.execute(request, actor=ACTOR, idempotency_key="tenant-key")
    other = type(ACTOR)(actor_type="agent", actor_id="agent-2")
    gateway.execute(request, actor=other, idempotency_key="tenant-key")
    assert sum(1 for method, _url in transport.calls if method == "POST") == 2
    scopes = conn.execute(
        "SELECT principal_id, project_id FROM github_gateway_requests "
        "WHERE idempotency_key='tenant-key' ORDER BY principal_id"
    ).fetchall()
    assert [tuple(row) for row in scopes] == [
        ("agent-1", "__default__"), ("agent-2", "__default__")
    ]


def test_idempotency_key_reuse_with_different_request_conflicts():
    conn = new_conn()
    gateway = make_gateway(conn, _pr_transport())
    gateway.execute(CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev"),
                    actor=ACTOR, idempotency_key="shared")
    with pytest.raises(IdempotencyConflictError):
        gateway.execute(CreatePullRequest(owner=_O, repository=_R, title="OTHER", head="x", base="dev"),
                        actor=ACTOR, idempotency_key="shared")


def test_key_reuse_with_final_line_whitespace_changed_conflicts():
    """A commit message differing only in trailing whitespace is a new request.

    Canonicalization removes trailing whitespace-only *lines*; it never edits the
    last line the caller wrote. If it did, these two would share one identity and
    the second call would replay the first — silently committing the earlier
    message and reporting it as this request's result.
    """
    conn = new_conn()
    transport = FakeTransport().route(
        "PUT", "/contents/docs/n.md", 200,
        {"commit": {"sha": "c" * 40}, "content": {"sha": "b" * 40, "path": "docs/n.md"}},
    )
    gateway = make_gateway(conn, transport)

    def request(message: str) -> UpdateRepositoryContent:
        return UpdateRepositoryContent(
            owner=_O, repository=_R, path="docs/n.md", branch="dev",
            message=message, content=b"same bytes",
        )

    gateway.execute(request("publish"), actor=ACTOR, idempotency_key="shared")
    with pytest.raises(IdempotencyConflictError):
        gateway.execute(request("publish "), actor=ACTOR, idempotency_key="shared")


def test_key_reuse_with_only_trailing_blank_lines_changed_replays():
    """Whole blank lines carry no intent, so removing them is not a new request."""
    conn = new_conn()
    transport = FakeTransport().route(
        "PUT", "/contents/docs/n.md", 200,
        {"commit": {"sha": "c" * 40}, "content": {"sha": "b" * 40, "path": "docs/n.md"}},
    )
    gateway = make_gateway(conn, transport)

    def request(message: str) -> UpdateRepositoryContent:
        return UpdateRepositoryContent(
            owner=_O, repository=_R, path="docs/n.md", branch="dev",
            message=message, content=b"same bytes",
        )

    first = gateway.execute(request("publish"), actor=ACTOR, idempotency_key="shared")
    replay = gateway.execute(
        request("publish\n\n  \n"), actor=ACTOR, idempotency_key="shared",
    )
    assert replay.execution_id == first.execution_id
    # One dispatch, not two.
    assert len([call for call in transport.calls if call[0] == "PUT"]) == 1


def test_transport_timeout_is_durable_unknown_and_never_redispatched():
    class TimeoutAfterDispatch(FakeTransport):
        def send(self, request):
            if request.method == "GET":
                return super().send(request)
            self.calls.append((request.method, request.url))
            raise TransportTimeoutError()

    conn = new_conn()
    _db, executions = make_services(conn)
    transport = TimeoutAfterDispatch()
    gateway = make_gateway(conn, transport)
    request = CreatePullRequest(
        owner=_O, repository=_R, title="SECRET_TITLE_NOT_EVIDENCE",
        head="feat", base="dev",
    )

    with pytest.raises(GitHubTimeoutError):
        gateway.execute(request, actor=ACTOR, idempotency_key="timeout")

    row = idempotency.load(
        conn, idempotency.LedgerIdentity(ACTOR.actor_id, "__default__", "timeout")
    )
    assert row is not None and row.status == "unknown"
    assert row.lease_owner is None and row.lease_expires_at is None
    assert "SECRET_TITLE_NOT_EVIDENCE" not in (row.external_state_evidence_json or "")
    assert '"head":"feat"' in (row.external_state_evidence_json or "")
    assert executions.get_execution(row.execution_id).status is ExecutionStatus.UNKNOWN
    assert len(transport.calls) == 3

    replay = gateway.execute(request, actor=ACTOR, idempotency_key="timeout")
    assert replay.not_forwarded_reason == "request_unknown"
    assert len(transport.calls) == 3


def test_workflow_timeout_preserves_the_exact_dispatched_correlation():
    class WorkflowTimeoutAfterDispatch(FakeTransport):
        dispatched_correlation = None

        def send(self, request):
            if request.method == "GET":
                return super().send(request)
            self.requests.append(request)
            self.calls.append((request.method, request.url))
            body = json.loads(request.body)
            self.dispatched_correlation = body["inputs"]["voscus_correlation_id"]
            raise TransportTimeoutError()

    conn = new_conn()
    transport = WorkflowTimeoutAfterDispatch().route(
        "GET", "/actions/workflows/ci.yml", 200,
        {"name": "CI", "state": "active"},
    )
    gateway = make_gateway(conn, transport)
    request = TriggerWorkflow(
        owner=_O, repository=_R, workflow_id="ci.yml", ref="dev",
        inputs={"suite": "unit"},
    )

    with pytest.raises(GitHubTimeoutError):
        gateway.execute(
            request, actor=ACTOR, idempotency_key="workflow-timeout"
        )

    row = idempotency.load(
        conn,
        idempotency.LedgerIdentity(
            ACTOR.actor_id, "__default__", "workflow-timeout"
        ),
    )
    assert row is not None and row.status == "unknown"
    correlation = transport.dispatched_correlation
    assert row.external_correlation_id == f"workflow-correlation:{correlation}"
    evidence = json.loads(row.external_state_evidence_json)
    assert evidence["workflow_correlation_id"] == correlation
    replay = gateway.execute(
        request, actor=ACTOR, idempotency_key="workflow-timeout"
    )
    assert replay.not_forwarded_reason == "request_unknown"
    assert sum(1 for method, _url in transport.calls if method == "POST") == 1


def test_terminal_persistence_failure_rolls_back_then_marks_unknown(monkeypatch):
    conn = new_conn()
    _db, executions = make_services(conn)
    transport = _pr_transport()
    gateway = make_gateway(conn, transport)
    original_update = idempotency.update

    def fail_success_update(connection, key, *, expected_fencing_token, **fields):
        if fields.get("status") == "succeeded":
            raise RuntimeError("injected terminal ledger failure")
        return original_update(
            connection, key, expected_fencing_token=expected_fencing_token, **fields
        )

    monkeypatch.setattr(idempotency, "update", fail_success_update)
    with pytest.raises(RuntimeError, match="terminal ledger failure"):
        gateway.execute(
            CreatePullRequest(
                owner=_O, repository=_R, title="t", head="feat", base="dev"
            ),
            actor=ACTOR, idempotency_key="terminal-failure",
        )

    row = idempotency.load(
        conn,
        idempotency.LedgerIdentity(
            ACTOR.actor_id, "__default__", "terminal-failure"
        ),
    )
    assert row is not None and row.status == "unknown"
    assert row.external_correlation_id == "pull:5"
    assert executions.get_execution(row.execution_id).status is ExecutionStatus.UNKNOWN
    assert sum(1 for method, _url in transport.calls if method == "POST") == 1
    assert "github_gateway_succeeded" not in event_types(conn)


def test_raw_content_and_secret_inputs_are_not_persisted():
    marker = "SUPER_SECRET_CONTENT_MARKER_ABC"
    secret_value = "DEPLOY_TOKEN_SECRET_VALUE_XYZ"
    conn = new_conn()
    _db, executions = make_services(conn)
    # content update carrying a marker
    ct = FakeTransport().route("PUT", "/contents/docs/n.md", 201,
                               {"commit": {"sha": "c"}, "content": {"sha": "b", "path": "docs/n.md"}})
    r1 = make_gateway(conn, ct).execute(
        UpdateRepositoryContent(owner=_O, repository=_R, path="docs/n.md", branch="dev",
                                message="m", content=marker.encode()),
        actor=ACTOR, idempotency_key="c-key")
    # workflow carrying a secret input value
    wt = (FakeTransport().route("GET", "/actions/workflows/ci.yml", 200, {"name": "CI", "state": "active"})
          .route("POST", "/workflows/ci.yml/dispatches", 204, None))
    with pytest.raises(GitHubUpstreamError):
        make_gateway(conn, wt).execute(
            TriggerWorkflow(owner=_O, repository=_R, workflow_id="ci.yml", ref="dev",
                            inputs={"token": secret_value}),
            actor=ACTOR, idempotency_key="w-key")
    conn.commit()
    blob = audit_metadata_blob(conn)
    assert marker not in blob and secret_value not in blob
    # not in the execution observed_effects / ledger safe result either
    effects = executions.get_execution(r1.execution_id).observed_effects or {}
    assert marker not in str(effects)
    ledger = conn.execute("SELECT safe_result_json FROM github_gateway_requests").fetchall()
    assert all(marker not in (row[0] or "") and secret_value not in (row[0] or "") for row in ledger)


def test_workflow_run_id_is_persisted_as_recovery_correlation():
    conn = new_conn()
    transport = (
        FakeTransport()
        .route("GET", "/actions/workflows/ci.yml", 200, {"name": "CI", "state": "active"})
        .route("POST", "/workflows/ci.yml/dispatches", 200,
               {"workflow_run_id": 91,
                "run_url": "https://api.github.com/repos/o/r/actions/runs/91"})
    )
    result = make_gateway(conn, transport).execute(
        TriggerWorkflow(owner=_O, repository=_R, workflow_id="ci.yml", ref="dev"),
        actor=ACTOR, idempotency_key="workflow-correlation",
    )
    row = idempotency.load(
        conn, idempotency.LedgerIdentity(
            ACTOR.actor_id, "__default__", "workflow-correlation"
        ),
    )
    assert result.github_result.workflow_run_id == 91
    assert row is not None and row.external_correlation_id == "workflow-run:91"


def test_workflow_terminal_persistence_failure_keeps_run_correlation(monkeypatch):
    conn = new_conn()
    _db, executions = make_services(conn)
    transport = (
        FakeTransport()
        .route("GET", "/actions/workflows/ci.yml", 200, {"name": "CI", "state": "active"})
        .route(
            "POST", "/workflows/ci.yml/dispatches", 200,
            {
                "workflow_run_id": 92,
                "run_url": "https://api.github.com/repos/o/r/actions/runs/92",
            },
        )
    )
    gateway = make_gateway(conn, transport)
    original_update = idempotency.update

    def fail_success_update(connection, key, *, expected_fencing_token, **fields):
        if fields.get("status") == "succeeded":
            raise RuntimeError("injected terminal ledger failure")
        return original_update(
            connection, key, expected_fencing_token=expected_fencing_token, **fields
        )

    monkeypatch.setattr(idempotency, "update", fail_success_update)
    with pytest.raises(RuntimeError, match="terminal ledger failure"):
        gateway.execute(
            TriggerWorkflow(
                owner=_O, repository=_R, workflow_id="ci.yml", ref="dev"
            ),
            actor=ACTOR,
            idempotency_key="workflow-terminal-failure",
        )

    row = idempotency.load(
        conn,
        idempotency.LedgerIdentity(
            ACTOR.actor_id, "__default__", "workflow-terminal-failure"
        ),
    )
    assert row is not None and row.status == "unknown"
    assert row.external_correlation_id == "workflow-run:92"
    assert executions.get_execution(row.execution_id).status is ExecutionStatus.UNKNOWN
    assert sum(1 for method, _url in transport.calls if method == "POST") == 1


# --- executor-level: consume-after-claim (R3) --------------------------------

def _issue_capability(conn, request, transport):
    config = make_config()
    client = GitHubClient(GitHubCredential.for_test(), transport, config)
    registry = CapabilityRegistry()
    assessment = preflight.assess(request, ACTOR.actor_id, config, client)
    policy = load_policy_file("policies/github.yaml")
    evaluation = evaluate_action(action=assessment.action, policy_set=policy,
                                 observation=assessment.connector_observation,
                                 facts_source=CONNECTOR_OBSERVED)
    capability = registry.issue_engine(
        request_fingerprint=assessment.request_fingerprint,
        assessment_fingerprint=assessment.assessment_fingerprint,
        action_id="a", decision_id="d", decision=evaluation.decision_result.decision.value,
        policy_version=policy.policy_version, policy_digest=policy_digest(policy),
        approval_reference=None, ttl_seconds=300, warnings=(),
    )
    return GitHubExecutor(
        config, registry, active_policy_digest=lambda: capability.policy_digest
    ), capability, client


def test_capability_is_single_use():
    request = CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev")
    transport = _pr_transport()
    executor, capability, client = _issue_capability(new_conn(), request, transport)
    executor.execute(request, capability, actor_id=ACTOR.actor_id, client=client)
    with pytest.raises(AuthorizationAlreadyUsedError):
        executor.execute(request, capability, actor_id=ACTOR.actor_id, client=client)


def test_policy_semantics_are_revalidated_immediately_before_dispatch():
    request = CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev")
    transport = _pr_transport()
    _executor, capability, client = _issue_capability(new_conn(), request, transport)
    # Use the registry that owns the capability while changing only the active
    # policy callback.
    owner = CapabilityRegistry()
    replacement = owner.issue_engine(
        request_fingerprint=capability.request_fingerprint,
        assessment_fingerprint=capability.assessment_fingerprint,
        action_id="a", decision_id="d", decision="WARN", policy_version="same",
        policy_digest=capability.policy_digest, approval_reference=None,
        ttl_seconds=300, warnings=(),
    )
    executor = GitHubExecutor(
        make_config(), owner, active_policy_digest=lambda: "changed",
    )
    transport.calls.clear()

    with pytest.raises(AuthorizationMismatchError):
        executor.execute(request, replacement, actor_id=ACTOR.actor_id, client=client)

    assert transport.calls == []


def test_stale_remote_state_invalidates_capability():
    request = CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev")
    transport = _pr_transport()
    executor, capability, client = _issue_capability(new_conn(), request, transport)
    # Forge a capability whose assessment fingerprint no longer matches (simulated drift)
    from voscus.github_gateway.authorization import CapabilityRegistry as _Reg  # noqa: PLC0415
    reg = _Reg()
    stale = reg.issue_engine(
        request_fingerprint=capability.request_fingerprint,
        assessment_fingerprint="different", action_id="a", decision_id="d",
        decision="WARN", policy_version="p", policy_digest="pd",
        approval_reference=None, ttl_seconds=300, warnings=(),
    )
    stale_executor = GitHubExecutor(
        make_config(), reg, active_policy_digest=lambda: stale.policy_digest
    )
    with pytest.raises(PreflightStaleError):
        stale_executor.execute(request, stale, actor_id=ACTOR.actor_id, client=client)
    with pytest.raises(AuthorizationAlreadyUsedError):  # consumed after claim, never reusable
        stale_executor.execute(request, stale, actor_id=ACTOR.actor_id, client=client)
    # a stale capability must never forward the mutation
    assert not transport.called("POST", "/pulls")


def test_delete_branch_verified_result():
    conn = new_conn()
    _db, _ex = make_services(conn)
    transport = (FakeTransport()
                 .route("GET", "/branches/feature", 200, branch_json("f1"))
                 .route("GET", "/repos/octocat/hello-world", 200, {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None))
    from tests.github_gateway_support import resolving_waiter  # noqa: PLC0415
    from voscus.github_gateway import DeleteBranch  # noqa: PLC0415
    gateway = make_gateway(conn, transport, waiter=resolving_waiter(conn, _db, outcome="approved"))
    result = gateway.execute(DeleteBranch(owner=_O, repository=_R, branch="feature", expected_sha="f1"),
                             actor=ACTOR, idempotency_key="del")
    assert result.github_result.deleted is True
    assert result.github_status_code == 204


def test_nonblocking_approval_retry_stays_pending_then_resumes_once():
    conn = new_conn()
    db, _executions = make_services(conn)
    transport = (FakeTransport()
                 .route("GET", "/branches/feature", 200, branch_json("f1"))
                 .route("GET", "/repos/octocat/hello-world", 200,
                        {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None))
    request = DeleteBranch(
        owner=_O, repository=_R, branch="feature", expected_sha="f1",
    )
    gateway = make_gateway(conn, transport)

    with pytest.raises(ApprovalPendingError) as first:
        gateway.execute(
            request, actor=ACTOR, idempotency_key="nonblocking-delete",
            wait_for_approval=False,
        )
    with pytest.raises(ApprovalPendingError) as retry:
        gateway.execute(
            request, actor=ACTOR, idempotency_key="nonblocking-delete",
            wait_for_approval=False,
        )

    assert first.value.approval_id == retry.value.approval_id
    assert not transport.called("DELETE", "/git/refs/heads/feature")
    db.resolve_approval(
        approval_id=first.value.approval_id, outcome="approved", reason="reviewed",
        reviewed_by="approver-1", identity_source="api_authenticated",
    )
    result = gateway.execute(
        request, actor=ACTOR, idempotency_key="nonblocking-delete",
        wait_for_approval=False,
    )
    replay = gateway.execute(
        request, actor=ACTOR, idempotency_key="nonblocking-delete",
        wait_for_approval=False,
    )
    assert result.forwarded is True and replay.to_dict() == result.to_dict()
    assert sum(
        method == "DELETE" and "/git/refs/heads/feature" in url
        for method, url in transport.calls
    ) == 1
