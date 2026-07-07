"""Integration tests: GitHub connector evaluation through the core engine.

Covers evaluate_preview (advisory, observation withheld) and evaluate_verified
(capability-gated, authoritative observation), decision outcomes derived from
engine invariants, canonical blast radius, provenance, error contracts, and
determinism.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import replace
from pathlib import Path

import pytest

from tests.factories import make_policy_set
from voscus.connectors.github import (
    GitHubConnector,
    GitHubEvaluationError,
    GitHubWebhookVerifier,
    InvalidGitHubEventError,
    MissingGitHubFieldError,
    UnsupportedGitHubEventError,
    VerifiedGitHubEvent,
)
from voscus.engine.action_schema import Action
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED, UNVERIFIED_INPUT
from voscus.engine.types import FinalDecision

FIXTURES = Path(__file__).parent / "fixtures" / "github"
TEST_SECRET = "integration-webhook-secret"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _sign(body: bytes) -> str:
    return "sha256=" + hmac.new(TEST_SECRET.encode(), body, hashlib.sha256).hexdigest()


def _verified(
    name: str, delivery_id: str | None = None, mutate=None
) -> VerifiedGitHubEvent:
    """Load a fixture, optionally mutate it, sign it, and run REAL verification."""
    payload = _load(name)
    if mutate is not None:
        mutate(payload)
    event_type = {
        "push.json": "push",
        "pull_request_opened.json": "pull_request",
        "pull_request_merged.json": "pull_request",
        "pull_request_closed_no_merge.json": "pull_request",
        "create_branch.json": "create",
        "create_tag.json": "create",
        "delete_branch.json": "delete",
    }[name]
    body = json.dumps(payload).encode("utf-8")
    return GitHubWebhookVerifier(TEST_SECRET).verify(
        raw_body=body,
        signature_header=_sign(body),
        event_type=event_type,
        delivery_id=delivery_id or f"it-{name}",
    )


@pytest.fixture(name="policy_set")
def _policy_set():
    return make_policy_set(policy_version="github-integration-test")


@pytest.fixture(name="template_result")
def _template_result(policy_set) -> EvaluationResult:
    """A real EvaluationResult used as the stub evaluator's return template."""
    action, _ = GitHubConnector().normalize_event("push", _load("push.json"))
    return evaluate_action(action=action, policy_set=policy_set)


def _capturing_evaluator(captured: dict, template: EvaluationResult):
    """Stub evaluator: records kwargs, returns the template restamped with the
    requested facts_source (so the connector's provenance contract holds)."""

    def _evaluator(**kwargs):
        captured.update(kwargs)
        captured["calls"] = captured.get("calls", 0) + 1
        return replace(template, facts_source=kwargs["facts_source"])

    return _evaluator


# ---------------------------------------------------------------------------
# Core evaluation flow
# ---------------------------------------------------------------------------


def test_evaluate_push_normalizes_and_calls_engine(policy_set, template_result):
    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    result = connector.evaluate_verified(_verified("push.json"), policy_set)

    assert isinstance(captured["action"], Action)
    assert isinstance(captured["observation"], ConnectorObservation)
    assert captured["policy_set"] is policy_set
    assert result.decision_result is template_result.decision_result  # sentinel returned


def test_evaluate_pull_request_normalizes_and_calls_engine(policy_set):
    result = GitHubConnector().evaluate_verified(
        _verified("pull_request_opened.json"), policy_set
    )
    assert isinstance(result, EvaluationResult)
    assert result.facts_source == CONNECTOR_OBSERVED


def test_evaluate_create_event_normalizes_and_calls_engine(policy_set):
    result = GitHubConnector().evaluate_verified(_verified("create_branch.json"), policy_set)
    assert isinstance(result, EvaluationResult)
    assert isinstance(result.blast_radius, SoftwareBlastRadius)


def test_evaluate_delete_event_normalizes_and_calls_engine(policy_set):
    result = GitHubConnector().evaluate_verified(_verified("delete_branch.json"), policy_set)
    assert isinstance(result, EvaluationResult)
    assert isinstance(result.decision_result.decision, FinalDecision)


# ---------------------------------------------------------------------------
# Decision outcomes — derived from engine invariants, never run-and-pin
# ---------------------------------------------------------------------------


def test_force_push_escalates_through_core_engine(policy_set):
    # Forced push normalizes to action_type=data_mutate → the engine's
    # action-type ESCALATE floor applies regardless of the numeric risk score.
    event = _verified("push.json", mutate=lambda p: p.update(forced=True))
    result = GitHubConnector().evaluate_verified(event, policy_set)

    assert result.decision_result.decision == FinalDecision.ESCALATE
    assert "REQUIRE_APPROVAL" not in json.dumps(result.to_dict())


def test_delete_ref_escalates_through_data_mutate_floor(policy_set):
    # delete → data_mutate → floor regardless of score; the floor reason is recorded.
    result = GitHubConnector().evaluate_verified(_verified("delete_branch.json"), policy_set)

    assert result.decision_result.decision == FinalDecision.ESCALATE
    assert any(
        "engine invariant: data_mutate" in reason
        for reason in result.decision_result.reasons
    )


def test_normal_push_uses_core_policy_and_risk_logic(policy_set):
    # This fixture normalizes with is_reversible=False (Task 3.1 conservative
    # rule) → operational risk 0.40; environment "unknown" (not production) +0;
    # 2 affected systems (not >5) +0; unknown users +0; no security signals;
    # no matching policy rules → overall = 0.80 × 0.40 = 0.32 < 0.50 WARN
    # threshold, and code_write has no escalation floor → ALLOW.
    result = GitHubConnector().evaluate_verified(_verified("push.json"), policy_set)

    assert result.decision_result.decision == FinalDecision.ALLOW
    assert result.decision_result.risk_scores.overall_risk == pytest.approx(0.32)
    assert result.decision_result.policy_version == "github-integration-test"


def test_pull_request_does_not_bypass_engine_with_requires_approval_false(policy_set):
    connector = GitHubConnector()

    # PR opened: permissions.requires_approval=False, code_write, risk 0.32 → ALLOW
    # comes from the engine's own logic, not from the connector-set flag.
    opened = connector.evaluate_verified(_verified("pull_request_opened.json"), policy_set)
    assert opened.decision_result.decision == FinalDecision.ALLOW

    # PR merged: also requires_approval=False, but data_mutate → the flag cannot
    # bypass the engine's escalation floor.
    merged = connector.evaluate_verified(_verified("pull_request_merged.json"), policy_set)
    assert merged.decision_result.decision == FinalDecision.ESCALATE


# ---------------------------------------------------------------------------
# Blast radius — canonical SoftwareBlastRadius via evaluate_verified
# ---------------------------------------------------------------------------


def test_push_files_flow_into_canonical_blast_radius(policy_set):
    result = GitHubConnector().evaluate_verified(_verified("push.json"), policy_set)

    assert isinstance(result.blast_radius, SoftwareBlastRadius)
    # services/api/main.py in the fixture → engine infers "api" from the
    # trusted observation.files_changed
    assert "api" in result.blast_radius.affected_systems


def test_multiple_services_are_counted_from_observed_files(policy_set):
    def add_two_services(payload):
        payload["commits"] = [
            {"added": [], "modified": ["services/auth/a.py"], "removed": []},
            {"added": ["services/payments/b.py"], "modified": [], "removed": []},
        ]

    event = _verified("push.json", mutate=add_two_services)
    result = GitHubConnector().evaluate_verified(event, policy_set)

    assert "auth" in result.blast_radius.affected_systems
    assert "payments" in result.blast_radius.affected_systems


def test_incomplete_file_observations_remain_conservative(policy_set):
    # files_changed_complete=False (webhook lists may be truncated) → inference
    # may expand with the repository identifier but never narrow.
    result = GitHubConnector().evaluate_verified(_verified("push.json"), policy_set)

    assert "repo:octocat/hello-world" in result.blast_radius.affected_systems


def test_unknown_users_are_reported_as_none(policy_set):
    # Policy B: unknown user impact is represented as None rather than falsely
    # reported as zero (it currently contributes the same numerical risk as a
    # known zero — documented, not denied).
    _, observation = GitHubConnector().normalize_event("push", _load("push.json"))
    assert observation.users_affected is None  # connector never fabricates a count

    result = GitHubConnector().evaluate_verified(_verified("push.json"), policy_set)
    assert result.blast_radius.affected_users is None
    assert "unknown" in result.blast_radius.human_summary


# ---------------------------------------------------------------------------
# Trust boundary / provenance
# ---------------------------------------------------------------------------


def test_preview_evaluation_withholds_observation_from_engine(policy_set, template_result):
    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    result = connector.evaluate_preview("push", _load("push.json"), policy_set)

    assert captured["observation"] is None
    assert captured["facts_source"] == UNVERIFIED_INPUT
    assert result.facts_source == UNVERIFIED_INPUT


def test_verified_evaluation_passes_observation_to_engine(policy_set, template_result):
    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    result = connector.evaluate_verified(_verified("push.json"), policy_set)

    assert isinstance(captured["observation"], ConnectorObservation)
    assert captured["facts_source"] == CONNECTOR_OBSERVED
    assert result.facts_source == CONNECTOR_OBSERVED


def test_observed_files_affect_blast_radius_only_when_verified(policy_set):
    connector = GitHubConnector()

    verified = connector.evaluate_verified(_verified("push.json"), policy_set)
    assert "api" in verified.blast_radius.affected_systems

    preview = connector.evaluate_preview("push", _load("push.json"), policy_set)
    assert "api" not in preview.blast_radius.affected_systems  # candidate facts inert


def test_payload_only_files_do_not_affect_blast_radius(policy_set):
    # The webhook INPUT carries a forged (ignored) "files" key naming a fake
    # service; PR normalization produces no file observation, so the forged
    # paths must have zero influence on either path.
    def forge_files(payload):
        payload["files"] = [{"filename": "services/fake-service/x.py"}]

    connector = GitHubConnector()
    event = _verified("pull_request_opened.json", mutate=forge_files)
    verified = connector.evaluate_verified(event, policy_set)
    assert "fake-service" not in verified.blast_radius.affected_systems

    payload = _load("pull_request_opened.json")
    forge_files(payload)
    preview = connector.evaluate_preview("pull_request", payload, policy_set)
    assert "fake-service" not in preview.blast_radius.affected_systems


def test_preview_and_verified_results_are_distinguishable(policy_set):
    connector = GitHubConnector()

    preview = connector.evaluate_preview("push", _load("push.json"), policy_set)
    verified = connector.evaluate_verified(_verified("push.json"), policy_set)

    assert preview.facts_source == UNVERIFIED_INPUT
    assert verified.facts_source == CONNECTOR_OBSERVED
    assert preview.to_dict()["facts_source"] == UNVERIFIED_INPUT
    assert verified.to_dict()["facts_source"] == CONNECTOR_OBSERVED


# ---------------------------------------------------------------------------
# Error handling / evaluator contract
# ---------------------------------------------------------------------------


def test_evaluate_rejects_invalid_event(policy_set, template_result):
    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    with pytest.raises(InvalidGitHubEventError, match="mapping"):
        connector.evaluate_preview("push", ["not", "a", "mapping"], policy_set)  # type: ignore[arg-type]
    assert captured.get("calls", 0) == 0  # normalization failed before the engine


def test_evaluate_verified_rejects_non_verified_event(policy_set, template_result):
    from unittest.mock import patch

    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    for fake_event in ({"event_type": "push"}, object()):
        with patch.object(connector, "normalize_event") as normalize_spy:
            with pytest.raises(
                InvalidGitHubEventError, match="requires a VerifiedGitHubEvent"
            ):
                connector.evaluate_verified(fake_event, policy_set)  # type: ignore[arg-type]
            normalize_spy.assert_not_called()
    assert captured.get("calls", 0) == 0  # the injected evaluator never ran


def test_evaluate_rejects_unsupported_event(policy_set):
    with pytest.raises(UnsupportedGitHubEventError, match="workflow_run"):
        GitHubConnector().evaluate_preview("workflow_run", _load("push.json"), policy_set)


def test_evaluate_verified_rejects_event_type_payload_shape_mismatch(policy_set):
    # A PR body verified under the event_type "push" fails required-field
    # validation at normalization (no before/after SHAs). Best-effort shape
    # check: the verifier authenticates bytes; the normalizer validates
    # structure. Structurally similar families (create vs delete) are NOT
    # universally distinguishable this way.
    payload = _load("pull_request_opened.json")
    body = json.dumps(payload).encode()
    event = GitHubWebhookVerifier(TEST_SECRET).verify(
        raw_body=body,
        signature_header=_sign(body),
        event_type="push",  # mismatched transport metadata
        delivery_id="it-mismatch",
    )
    with pytest.raises(MissingGitHubFieldError):
        GitHubConnector().evaluate_verified(event, policy_set)


def test_evaluator_must_return_evaluation_result(policy_set):
    connector = GitHubConnector(evaluator=lambda **kwargs: {"decision": "ALLOW"})
    with pytest.raises(GitHubEvaluationError, match="invalid result"):
        connector.evaluate_verified(_verified("push.json"), policy_set)


def test_evaluator_result_provenance_must_match_requested_source(policy_set, template_result):
    # A stub that ignores the requested facts_source and returns an
    # unverified_input-stamped result must not slip through evaluate_verified.
    connector = GitHubConnector(evaluator=lambda **kwargs: template_result)
    assert template_result.facts_source == UNVERIFIED_INPUT
    with pytest.raises(GitHubEvaluationError, match="inconsistent provenance"):
        connector.evaluate_verified(_verified("push.json"), policy_set)


def test_engine_failure_is_wrapped_as_github_evaluation_error(policy_set):
    def failing_evaluator(**kwargs):
        raise DecisionEngineError("internal-detail")

    connector = GitHubConnector(evaluator=failing_evaluator)
    with pytest.raises(GitHubEvaluationError) as exc_info:
        connector.evaluate_verified(_verified("push.json"), policy_set)

    assert isinstance(exc_info.value.__cause__, DecisionEngineError)
    assert "internal-detail" not in str(exc_info.value)


def test_unexpected_value_error_propagates_unwrapped(policy_set):
    # Programming errors must not be mislabeled as engine failures.
    def buggy_evaluator(**kwargs):
        raise ValueError("boom")

    connector = GitHubConnector(evaluator=buggy_evaluator)
    with pytest.raises(ValueError, match="boom") as exc_info:
        connector.evaluate_verified(_verified("push.json"), policy_set)
    assert not isinstance(exc_info.value, GitHubEvaluationError)


# ---------------------------------------------------------------------------
# Determinism / identity
# ---------------------------------------------------------------------------


def test_repeated_event_evaluation_uses_same_action_identity(policy_set, template_result):
    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    connector.evaluate_verified(_verified("push.json", delivery_id="it-same"), policy_set)
    first_id = captured["action"].id
    connector.evaluate_verified(_verified("push.json", delivery_id="it-same"), policy_set)
    second_id = captured["action"].id

    assert first_id == second_id  # webhook retries do not create unrelated actions


def test_same_body_with_different_delivery_ids_produces_different_action_ids(
    policy_set, template_result
):
    # Normalizer owns action identity (delivery-seeded); the verifier owns
    # authenticated-byte identity. A replayed signed body with a different
    # delivery ID changes Action.id but NOT body_fingerprint — the future
    # route's replay strategy must include the fingerprint together with
    # delivery ID, receipt time, and a bounded window, scoped per webhook
    # configuration so separate integrations are never conflated.
    captured: dict = {}
    connector = GitHubConnector(evaluator=_capturing_evaluator(captured, template_result))

    event_a = _verified("push.json", delivery_id="it-replay-a")
    event_b = _verified("push.json", delivery_id="it-replay-b")

    connector.evaluate_verified(event_a, policy_set)
    id_a = captured["action"].id
    connector.evaluate_verified(event_b, policy_set)
    id_b = captured["action"].id

    assert id_a != id_b
    assert event_a.body_fingerprint == event_b.body_fingerprint


def test_repeated_evaluation_produces_identical_decision(policy_set):
    connector = GitHubConnector()
    result1 = connector.evaluate_verified(_verified("push.json"), policy_set)
    result2 = connector.evaluate_verified(_verified("push.json"), policy_set)

    # Deterministic fields only — excludes runtime metadata.
    for res_a, res_b in ((result1.decision_result, result2.decision_result),):
        assert res_a.decision == res_b.decision
        assert res_a.triggered_rules == res_b.triggered_rules
        assert res_a.risk_scores.to_dict() == res_b.risk_scores.to_dict()
        assert res_a.blast_radius.to_dict() == res_b.blast_radius.to_dict()
        assert res_a.policy_version == res_b.policy_version
        assert res_a.reasons == res_b.reasons
        assert res_a.payload_scan_stop_reason == res_b.payload_scan_stop_reason


# ---------------------------------------------------------------------------
# Smoke
# ---------------------------------------------------------------------------


def test_examples_policy_smoke():
    # examples.yaml is mutable documentation, not a test contract — no exact
    # decision or version assertions.
    policy_set = load_policy_file("policies/examples.yaml")
    result = GitHubConnector().evaluate_verified(_verified("push.json"), policy_set)
    assert isinstance(result, EvaluationResult)
    assert isinstance(result.decision_result.decision, FinalDecision)
