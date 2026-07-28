"""Runtime linkage, idempotency, capability lifecycle, and R2/R4 guarantees."""

from __future__ import annotations

import pytest

from voscus.db.audit_hash import verify_audit_chain
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway import CreatePullRequest, TriggerWorkflow, UpdateRepositoryContent
from voscus.github_gateway.authorization import AuthorizationAlreadyUsedError, CapabilityRegistry
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import IdempotencyConflictError, PreflightStaleError
from voscus.github_gateway.executor import GitHubExecutor
from voscus.github_gateway import preflight
from voscus.github_gateway.policy import policy_digest
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED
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


def test_idempotency_key_reuse_with_different_request_conflicts():
    conn = new_conn()
    gateway = make_gateway(conn, _pr_transport())
    gateway.execute(CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev"),
                    actor=ACTOR, idempotency_key="shared")
    with pytest.raises(IdempotencyConflictError):
        gateway.execute(CreatePullRequest(owner=_O, repository=_R, title="OTHER", head="x", base="dev"),
                        actor=ACTOR, idempotency_key="shared")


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
    wt = (FakeTransport().route("GET", "/workflows/ci.yml", 200, {"name": "CI", "state": "active"})
          .route("POST", "/workflows/ci.yml/dispatches", 204, None))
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
    return GitHubExecutor(config, registry), capability, client


def test_capability_is_single_use():
    request = CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev")
    transport = _pr_transport()
    executor, capability, client = _issue_capability(new_conn(), request, transport)
    executor.execute(request, capability, actor_id=ACTOR.actor_id, client=client)
    with pytest.raises(AuthorizationAlreadyUsedError):
        executor.execute(request, capability, actor_id=ACTOR.actor_id, client=client)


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
    stale_executor = GitHubExecutor(make_config(), reg)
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
