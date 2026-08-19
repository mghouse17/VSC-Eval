"""Golden decision integration tests (Task 4.6).

Tier A pins the headline outcomes of the SHIPPED production policy
(policies/default.yaml) through the real POST /decisions route: an
intentional edit to that policy must fail these tests.

Tier B runs the full authenticated GitHub pipeline (HMAC verify ->
normalize -> evaluate -> persist -> audit) against the checked-in
integration policy (tests/fixtures/policies/integration_github.yaml).

Product contracts asserted throughout: canonical decisions
(ALLOW/WARN/ESCALATE/BLOCK — never the legacy REQUIRE_APPROVAL alias),
triggered rule IDs, facts_source provenance, BLOCK creating no pending
approval while ESCALATE creates one, and audit-chain validity.
Exact risk values / uuid5 IDs / role / urgency are implementation-
regression pins and are labeled as such where asserted.
"""

from __future__ import annotations

import json
import logging
import uuid

import pytest

from tests.factories import make_action_dict
from tests.integration_support import (
    AUTH_FILE_PATH,
    BENIGN_FILE_PATHS,
    INTEGRATION_POLICY_PATH,
    SECRET_METADATA_FILE_PATH,
    SECRET_PLACEHOLDER,
    assert_chain_valid,
    make_file_db,
    make_push_payload,
    process_github_event,
    run_cli,
    table_counts,
)
from voscus.app import create_app
from voscus.config import Config
from voscus.connectors.github import GitHubConnector
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.engine.types import FinalDecision
from voscus.policy_provider import PolicyProvider

pytestmark = pytest.mark.integration


# ---------------------------------------------------------------------------
# Tier A: shipped default policy through the real POST /decisions route
# ---------------------------------------------------------------------------


class DefaultPolicyConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/default.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _default_policy_app():
    app = create_app(DefaultPolicyConfig)
    return app.test_client(), app.config["VOSCUS_DB_SERVICE"]


def _post_decision(client, **overrides):
    body = {"action": make_action_dict(agent_id="test-agent", **overrides)}
    return client.post(
        "/decisions", json=body,
        headers={
            "X-Voscus-API-Key": "test-key",
            "Idempotency-Key": "idem-golden-decision",
        },
    )


def test_default_policy_blocks_global_permission_grant():
    """default.yaml golden: a global-scope permission grant is hard-blocked.

    execution_scope="global" is required — the block-global-permission-grant
    rule matches no other scope.
    """
    client, svc = _default_policy_app()
    response = _post_decision(
        client, action_type="permission_grant", execution_scope="global"
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "BLOCK"
    assert "block-global-permission-grant" in body["triggered_rules"]

    conn = svc.connection
    row = conn.execute("SELECT decision FROM decisions").fetchone()
    assert row["decision"] == "BLOCK"
    # Product contract: BLOCK never creates a pending approval.
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0


def test_default_policy_escalates_production_config_change():
    """default.yaml golden: a production config change requires human approval."""
    client, svc = _default_policy_app()
    response = _post_decision(
        client, action_type="config_change", execution_scope="production"
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "ESCALATE"
    assert "approval-production-config-change" in body["triggered_rules"]

    # Product contract: ESCALATE creates exactly one pending approval.
    esc = svc.connection.execute("SELECT * FROM escalations").fetchone()
    assert esc is not None
    assert esc["status"] == "pending"
    # Implementation-regression pins: role is hardcoded "admin" (there is no
    # escalate_to policy key) and urgency derives from blast scope
    # (production -> organization -> "high").
    assert esc["role"] == "admin"
    assert esc["urgency"] == "high"


def test_default_policy_warns_local_code_write():
    """default.yaml golden: a local code write is WARN — visible, not gated."""
    client, svc = _default_policy_app()
    response = _post_decision(client, action_type="code_write", execution_scope="local")
    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "WARN"
    assert "warn-local-code-write" in body["triggered_rules"]
    assert svc.connection.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0


def test_default_policy_allows_benign_repository_code_write():
    """default.yaml golden: an ordinary reversible repository code write is ALLOW."""
    client, svc = _default_policy_app()
    response = _post_decision(client, action_type="code_write")
    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "ALLOW"
    assert body["triggered_rules"] == []
    assert_chain_valid(svc)


# ---------------------------------------------------------------------------
# Tier B: GitHub pipeline goldens with the integration policy
# ---------------------------------------------------------------------------


@pytest.fixture(name="policy_set", scope="module")
def _policy_set():
    return PolicyProvider.from_file(INTEGRATION_POLICY_PATH).get()


@pytest.fixture(name="db_path")
def _db_path(tmp_path):
    return make_file_db(tmp_path)


@pytest.fixture(name="svc")
def _svc(db_path):
    conn = connect_db(str(db_path))
    service = DatabaseService(conn)
    yield service
    conn.close()


def test_github_secret_metadata_push_is_blocked_and_persisted(svc, policy_set):
    """Golden: a push whose payload metadata contains a secret-like string is BLOCKed.

    Precise scope: GitHub push webhooks carry changed-file PATHS and commit
    metadata, not file contents — this proves payload-string policy
    enforcement (the secret-like value rides in a changed-file path), NOT
    repository diff/content scanning.
    """
    processed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=(SECRET_METADATA_FILE_PATH,)),
        delivery_id="int-secret-1",
    )
    assert processed.result.decision_result.decision == FinalDecision.BLOCK
    assert "never_expose_secrets" in processed.result.decision_result.triggered_rules
    assert processed.result.facts_source == "connector_observed"

    conn = svc.connection
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 1
    decision_row = conn.execute("SELECT decision FROM decisions").fetchone()
    assert decision_row["decision"] == "BLOCK"
    # Product contract: BLOCK creates no pending approval.
    assert processed.escalation_id is None
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0
    event_types = {
        r["event_type"] for r in conn.execute("SELECT event_type FROM audit_log").fetchall()
    }
    assert {"action_recorded", "decision_recorded"} <= event_types
    assert_chain_valid(svc)


def test_github_secret_metadata_is_not_leaked_by_read_surfaces(
    svc, db_path, policy_set, capsys, caplog
):
    """The secret-like string must not appear on any read surface.

    Persistence may store the source payload for auditability; read surfaces
    (evaluation result, CLI audit output, logs) must not echo the secret-like
    string.
    """
    with caplog.at_level(logging.DEBUG):
        processed = process_github_event(
            svc,
            policy_set,
            payload=make_push_payload(modified=(SECRET_METADATA_FILE_PATH,)),
            delivery_id="int-secret-2",
        )
    assert SECRET_PLACEHOLDER not in json.dumps(processed.result.to_dict())
    assert SECRET_PLACEHOLDER not in caplog.text

    code, out, err = run_cli(capsys, ["audit", "log", "--db", str(db_path)])
    assert code == 0
    assert SECRET_PLACEHOLDER not in out
    assert SECRET_PLACEHOLDER not in err

    code, out, err = run_cli(capsys, ["audit", "log", "--json", "--db", str(db_path)])
    assert code == 0
    assert SECRET_PLACEHOLDER not in out
    assert SECRET_PLACEHOLDER not in err


def test_github_auth_path_push_escalates_with_pending_approval(svc, policy_set):
    """Golden: a push touching src/auth/ escalates and queues a pending approval."""
    processed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=(AUTH_FILE_PATH,)),
        delivery_id="int-auth-1",
    )
    dr = processed.result.decision_result
    assert dr.decision == FinalDecision.ESCALATE
    assert "auth_code_requires_review" in dr.triggered_rules
    # The POLICY RULE forces ESCALATE — risk stays below every threshold.
    assert dr.risk_threshold_triggered is None
    assert dr.risk_scores.overall_risk < 0.50

    # Product contract: ESCALATE creates a pending approval.
    assert processed.escalation_id is not None
    esc = svc.connection.execute(
        "SELECT * FROM escalations WHERE escalation_id = ?", (processed.escalation_id,)
    ).fetchone()
    assert esc["status"] == "pending"
    assert esc["decision_id"] == processed.decision_id
    # Implementation-regression pins: role hardcoded "admin"; urgency from
    # blast scope (repository push -> team -> "medium").
    assert esc["role"] == "admin"
    assert esc["urgency"] == "medium"
    assert_chain_valid(svc)


def test_github_benign_push_is_allowed_and_audited(svc, policy_set):
    """Golden: an ordinary utility-path push is ALLOWed, audited, approval-free."""
    processed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-benign-1",
    )
    dr = processed.result.decision_result
    assert dr.decision == FinalDecision.ALLOW
    assert dr.triggered_rules == ()
    assert dr.risk_scores.overall_risk < 0.50
    assert processed.escalation_id is None

    conn = svc.connection
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0
    event_types = {
        r["event_type"] for r in conn.execute("SELECT event_type FROM audit_log").fetchall()
    }
    assert {"action_recorded", "decision_recorded"} <= event_types
    # Canonical vocabulary only — the legacy alias must never serialize.
    assert "REQUIRE_APPROVAL" not in json.dumps(processed.result.to_dict())
    assert_chain_valid(svc)


def test_github_golden_pipeline_is_deterministic_across_databases(tmp_path, policy_set):
    """The same signed event yields identical decisions in independent databases."""
    payload = make_push_payload(modified=(AUTH_FILE_PATH,))
    processed = []
    for name in ("first.db", "second.db"):
        conn = connect_db(str(make_file_db(tmp_path, name)))
        try:
            processed.append(
                process_github_event(
                    DatabaseService(conn),
                    policy_set,
                    payload=payload,
                    delivery_id="int-determinism-1",
                )
            )
        finally:
            conn.close()
    first, second = processed

    # Product contract: deterministic decision content.
    for one, two in ((first, second),):
        assert one.result.decision_result.decision == two.result.decision_result.decision
        assert (
            one.result.decision_result.triggered_rules
            == two.result.decision_result.triggered_rules
        )
        assert (
            one.result.decision_result.risk_scores.to_dict()
            == two.result.decision_result.risk_scores.to_dict()
        )
        assert one.result.facts_source == two.result.facts_source

    # Implementation-regression pin: action identity is uuid5 of the delivery id,
    # so webhook retries reuse the same Action id.
    expected_id = uuid.uuid5(uuid.NAMESPACE_URL, "github:delivery:int-determinism-1")
    assert first.action_id == second.action_id == str(expected_id)


def test_scoring_regression_pins_exact_golden_risk_values(tmp_path, policy_set):
    """Scoring-regression pins for the Tier-B golden risk values.

    These values depend on the current GitHub normalization defaults and
    risk-weighting formula. They are scoring-regression pins, not
    product-level decision contracts.

    Derivation (weights: security 0.15, operational 0.80, compliance 0.05):
      - push actions normalize as not-reversible -> operational 0.40
      - benign (policy ALLOW):      0.80 * 0.40              = 0.32
      - policy-matched (ESCALATE):  0.32 + 0.05 * 0.70       = 0.355
    """
    conn = connect_db(str(make_file_db(tmp_path)))
    try:
        svc = DatabaseService(conn)
        benign = process_github_event(
            svc,
            policy_set,
            payload=make_push_payload(modified=BENIGN_FILE_PATHS),
            delivery_id="int-scoring-benign",
        )
        escalated = process_github_event(
            svc,
            policy_set,
            payload=make_push_payload(modified=(AUTH_FILE_PATH,)),
            delivery_id="int-scoring-auth",
        )
    finally:
        conn.close()
    assert benign.result.decision_result.risk_scores.overall_risk == pytest.approx(0.32)
    assert escalated.result.decision_result.risk_scores.overall_risk == pytest.approx(0.355)


def test_integration_policy_auth_regex_matches_auth_path_payload(policy_set):
    """Fixture sanity: the auth rule regex matches the real normalized payload shape.

    Guards against payload-shape drift silently defusing the golden ESCALATE:
    the rule must fire from normalization alone (no observation required).
    """
    result = GitHubConnector().evaluate_preview(
        "push",
        make_push_payload(modified=(AUTH_FILE_PATH,)),
        policy_set,
    )
    assert "auth_code_requires_review" in result.decision_result.triggered_rules
    assert result.decision_result.decision == FinalDecision.ESCALATE
