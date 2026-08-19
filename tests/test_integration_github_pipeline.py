"""GitHub pipeline integration tests (Task 4.6).

Exercise the real in-process pipeline — raw signed bytes -> HMAC
verification -> normalization -> trusted ConnectorObservation -> engine ->
persistence -> audit — plus authentication failures, preview-vs-persistent
equivalence, non-persistence guarantees, rollback atomicity, and the
unverified-vs-connector-observed trust boundary. No mocks except one
injected persistence failure (test 12); no network; no webhook HTTP route
exists yet, so the composition below is the same one a future route would run.
"""

from __future__ import annotations

import json
import sqlite3
from unittest.mock import patch

import pytest

from tests.factories import make_action_dict
from tests.integration_support import (
    AUTH_FILE_PATH,
    BENIGN_FILE_PATHS,
    INTEGRATION_POLICY_PATH,
    WEBHOOK_SECRET,
    assert_chain_valid,
    make_file_db,
    make_push_payload,
    process_github_event,
    run_cli,
    sign_github_body,
    table_counts,
    verify_github_event,
)
from voscus.app import create_app
from voscus.config import Config
from voscus.connectors.github import (
    GitHubConnector,
    GitHubSignatureVerificationError,
    GitHubWebhookVerifier,
    InvalidGitHubEventError,
    UnsupportedGitHubEventError,
)
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.types import FinalDecision
from voscus.policy_provider import PolicyProvider

pytestmark = pytest.mark.integration

_SIGNATURE_FAILURE_MESSAGE = "GitHub webhook signature verification failed"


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


class IntegrationPolicyConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = INTEGRATION_POLICY_PATH
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _http_app():
    app = create_app(IntegrationPolicyConfig)
    return app.test_client(), app.config["VOSCUS_DB_SERVICE"].connection


_HEADERS = {
    "X-Voscus-API-Key": "test-key",
    "Idempotency-Key": "idem-integration-github-pipeline",
}


# ---------------------------------------------------------------------------
# Pipeline linkage and provenance
# ---------------------------------------------------------------------------


def test_pipeline_persists_the_exact_evaluated_action(svc, policy_set):
    """The ONE normalized Action flows through evaluation AND persistence."""
    processed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-linkage-1",
    )
    conn = svc.connection

    action_row = conn.execute("SELECT * FROM actions").fetchone()
    assert action_row["action_id"] == processed.action_id == str(processed.action.id)
    # The persisted payload is exactly the evaluated action's payload.
    assert json.loads(action_row["payload_json"]) == processed.action.payload

    decision_row = conn.execute("SELECT * FROM decisions").fetchone()
    assert decision_row["decision_id"] == processed.decision_id
    assert decision_row["action_id"] == processed.action_id

    recorded = conn.execute(
        "SELECT * FROM audit_log WHERE event_type = 'action_recorded'"
    ).fetchone()
    assert recorded["action_id"] == processed.action_id
    # Audit actor is the verified event's sender login (webhook provenance).
    assert recorded["actor_id"] == processed.action.agent_id == "octocat"

    decided = conn.execute(
        "SELECT * FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert decided["action_id"] == processed.action_id
    assert decided["decision_id"] == processed.decision_id


def test_pipeline_stamps_connector_observed_provenance_end_to_end(svc, policy_set):
    processed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-provenance-1",
    )
    assert processed.result.facts_source == "connector_observed"

    decided = svc.connection.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    metadata = json.loads(decided["metadata_json"])
    assert metadata["facts_source"] == "connector_observed"
    for key in ("policy_version", "reasons", "payload_scan_stop_reason"):
        assert key in metadata


def test_pipeline_preserves_repository_and_commit_context(svc, policy_set):
    processed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-context-1",
    )
    row = svc.connection.execute("SELECT * FROM actions").fetchone()
    payload = json.loads(row["payload_json"])
    assert payload["repository"] == "octocat/hello-world"
    assert payload["branch"] == "main"
    assert payload["before_sha"] == "a" * 40
    assert payload["after_sha"] == "b" * 40
    assert payload["modified_files"] == sorted(BENIGN_FILE_PATHS)
    assert row["target_resource"] == "repo:octocat/hello-world"
    assert processed.observation.files_changed == tuple(sorted(BENIGN_FILE_PATHS))


def test_verified_pipeline_persists_observation_driven_blast_radius(svc, policy_set):
    """Observation authority at the persistence layer.

    The verified path infers affected systems from OBSERVED file paths
    (services/api/... -> "api"); the unverified preview of the identical
    payload has no observation and falls back to the structural
    target_system only.
    """
    payload = make_push_payload(modified=("services/api/main.py",))
    processed = process_github_event(
        svc, policy_set, payload=payload, delivery_id="int-blast-1"
    )
    persisted = json.loads(
        svc.connection.execute(
            "SELECT blast_radius_json FROM audit_log WHERE event_type = 'decision_recorded'"
        ).fetchone()["blast_radius_json"]
    )
    assert "api" in persisted["affected_systems"]
    assert "api" in processed.result.blast_radius.affected_systems

    preview = GitHubConnector().evaluate_preview("push", payload, policy_set)
    assert preview.facts_source == "unverified_input"
    assert preview.blast_radius.affected_systems == ["github"]


def test_evaluate_verified_wrapper_agrees_with_composed_pipeline(policy_set):
    """The connector wrapper and the composed pipeline are the same pipeline.

    Compare stable semantic fields only — never full to_dict() equality — so
    incidental serialization/generated fields cannot make this brittle.
    """
    payload = make_push_payload(modified=(AUTH_FILE_PATH,))
    event = verify_github_event(payload, delivery_id="int-wrapper-1")

    wrapper = GitHubConnector().evaluate_verified(event, policy_set)

    action, observation = GitHubConnector().normalize_event(
        event.event_type, event.payload, delivery_id=event.delivery_id
    )
    composed = evaluate_action(
        action=action,
        policy_set=policy_set,
        observation=observation,
        facts_source=CONNECTOR_OBSERVED,
    )

    assert wrapper.decision_result.decision == composed.decision_result.decision
    assert wrapper.decision_result.triggered_rules == composed.decision_result.triggered_rules
    assert (
        wrapper.decision_result.risk_scores.to_dict()
        == composed.decision_result.risk_scores.to_dict()
    )
    assert wrapper.blast_radius.to_dict() == composed.blast_radius.to_dict()
    assert wrapper.decision_result.policy_version == composed.decision_result.policy_version
    assert wrapper.facts_source == composed.facts_source == "connector_observed"


# ---------------------------------------------------------------------------
# Preview vs persistent paths
# ---------------------------------------------------------------------------


def test_evaluate_and_decisions_routes_agree_on_decision_content():
    """Identical action body: /evaluate previews, /decisions persists — same decision."""
    client, conn = _http_app()
    body = {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="code_write",
            payload={"modified_files": [AUTH_FILE_PATH]},
        )
    }
    preview = client.post("/evaluate", json=body, headers=_HEADERS)
    assert preview.status_code == 200
    assert table_counts(conn) == {t: 0 for t in table_counts(conn)}

    persistent = client.post("/decisions", json=body, headers=_HEADERS)
    assert persistent.status_code == 200

    preview_body, persistent_body = preview.get_json(), persistent.get_json()
    for field in ("decision", "triggered_rules", "policy_version", "risk_scores"):
        assert preview_body[field] == persistent_body[field]
    assert preview_body["decision"] == "ESCALATE"
    counts = table_counts(conn)
    assert counts["actions"] == 1
    assert counts["decisions"] == 1
    assert counts["escalations"] == 1


def test_evaluate_route_writes_no_rows():
    """POST /evaluate is preview-only: zero rows in every pipeline table."""
    client, conn = _http_app()
    body = {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="code_write",
            payload={"modified_files": [AUTH_FILE_PATH]},
        )
    }
    response = client.post("/evaluate", json=body, headers=_HEADERS)
    assert response.status_code == 200
    assert response.get_json()["decision"] == "ESCALATE"
    assert table_counts(conn) == {
        "actions": 0,
        "decisions": 0,
        "escalations": 0,
        "audit_log": 0,
    }


def test_cli_evaluate_creates_no_database(tmp_path, monkeypatch, capsys):
    """voscus evaluate is preview-only: it never creates or opens a database."""
    never_db = tmp_path / "never.db"
    monkeypatch.setenv("VOSCUS_DB_PATH", str(never_db))
    action_path = tmp_path / "action.json"
    action_path.write_text(
        json.dumps(make_action_dict(agent_id="cli-agent")), encoding="utf-8"
    )
    code, out, _ = run_cli(
        capsys,
        [
            "evaluate",
            "--action-json",
            str(action_path),
            "--policy",
            INTEGRATION_POLICY_PATH,
            "--json",
        ],
    )
    assert code == 0
    assert json.loads(out)["decision"] == "ALLOW"
    assert not never_db.exists()


# ---------------------------------------------------------------------------
# Authentication failures — rejected events persist nothing
# ---------------------------------------------------------------------------


def test_invalid_signature_variants_rejected_with_no_rows(svc):
    """Every signature failure raises one sanitized error and writes nothing."""
    payload = make_push_payload(modified=BENIGN_FILE_PATHS)
    body = json.dumps(payload).encode("utf-8")
    good_signature = sign_github_body(body)
    verifier = GitHubWebhookVerifier(WEBHOOK_SECRET)

    bad_signatures = [
        sign_github_body(body, secret="wrong-secret"),
        None,  # missing header
        "sha1=" + good_signature.removeprefix("sha256="),  # wrong algorithm
        "sha256=" + "z" * 64,  # non-hex digest
        good_signature[:-10],  # truncated digest
    ]
    for signature in bad_signatures:
        with pytest.raises(GitHubSignatureVerificationError) as exc_info:
            verifier.verify(
                raw_body=body,
                signature_header=signature,
                event_type="push",
                delivery_id="int-badsig-1",
            )
        assert str(exc_info.value) == _SIGNATURE_FAILURE_MESSAGE
        assert WEBHOOK_SECRET not in str(exc_info.value)

    # Body altered after signing: valid-format signature, wrong digest.
    with pytest.raises(GitHubSignatureVerificationError):
        verifier.verify(
            raw_body=body + b" ",
            signature_header=good_signature,
            event_type="push",
            delivery_id="int-badsig-2",
        )

    # Correctly signed but malformed JSON body.
    raw = b"not json"
    with pytest.raises(InvalidGitHubEventError):
        verifier.verify(
            raw_body=raw,
            signature_header=sign_github_body(raw),
            event_type="push",
            delivery_id="int-badjson-1",
        )

    # No rejected event reached persistence.
    assert table_counts(svc.connection) == {
        "actions": 0,
        "decisions": 0,
        "escalations": 0,
        "audit_log": 0,
    }


def test_unsupported_event_type_never_reaches_persistence(svc, policy_set):
    """A verified but unsupported event type fails normalization, writes nothing."""
    event = verify_github_event(
        make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-unsupported-1",
        event_type="workflow_run",
    )
    with pytest.raises(UnsupportedGitHubEventError):
        GitHubConnector().evaluate_verified(event, policy_set)
    assert table_counts(svc.connection) == {
        "actions": 0,
        "decisions": 0,
        "escalations": 0,
        "audit_log": 0,
    }


# ---------------------------------------------------------------------------
# Replay and rollback atomicity
# ---------------------------------------------------------------------------


def test_current_replayed_delivery_id_raises_sqlite_integrity_error_without_partial_writes(
    svc, policy_set
):
    """Current implementation behavior: a replayed delivery id hits the actions PK.

    persist_evaluation does not wrap store errors, so sqlite3.IntegrityError
    escapes today (idempotent replay handling would be a future contract
    change requiring this test's update). The PRODUCT contract asserted here:
    a duplicate delivery creates no partial duplicated state.
    """
    payload = make_push_payload(modified=(AUTH_FILE_PATH,))
    process_github_event(svc, policy_set, payload=payload, delivery_id="int-replay-1")
    counts_before = table_counts(svc.connection)

    with pytest.raises(sqlite3.IntegrityError):
        process_github_event(svc, policy_set, payload=payload, delivery_id="int-replay-1")

    assert table_counts(svc.connection) == counts_before
    assert_chain_valid(svc)


def test_persistence_failure_rolls_back_pipeline_and_preserves_chain(svc, policy_set):
    """A mid-transaction failure leaves no partial rows and an intact audit chain."""
    process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-rollback-seed",
    )
    counts_before = table_counts(svc.connection)

    with patch(
        "voscus.db.service.create_escalation",
        side_effect=sqlite3.OperationalError("injected failure"),
    ):
        with pytest.raises(sqlite3.OperationalError):
            process_github_event(
                svc,
                policy_set,
                payload=make_push_payload(modified=(AUTH_FILE_PATH,)),
                delivery_id="int-rollback-1",
            )

    # Full rollback: no decision-without-escalation, no orphan audit rows.
    assert table_counts(svc.connection) == counts_before
    assert_chain_valid(svc)


# ---------------------------------------------------------------------------
# Trust boundary: unverified input vs connector observation
# ---------------------------------------------------------------------------


def test_unverified_preview_cannot_self_report_trusted_environment_or_blast_radius(
    svc, policy_set
):
    """Unverified callers cannot self-report trusted facts; observations can.

    (a) The unverified preview of a GitHub payload keeps unverified_input
        provenance and a structural-only blast radius.
    (b) A caller-crafted action claiming production/blast facts in its payload
        gets identical risk to the same action without the claims, stays
        unverified_input, and persists nothing via /evaluate.
    (c) The verified connector path legitimately contributes observed facts.
    """
    payload = make_push_payload(modified=("services/api/main.py",))

    # (a) Unverified preview: no observation, structural fallback only.
    preview = GitHubConnector().evaluate_preview("push", payload, policy_set)
    assert preview.facts_source == "unverified_input"
    assert preview.blast_radius.affected_systems == ["github"]

    # (b) Payload claims are not authoritative through the real /evaluate route.
    client, conn = _http_app()
    claiming = {
        "action": make_action_dict(
            agent_id="test-agent",
            payload={
                "environment": "production",
                "services": ["a", "b", "c", "d", "e", "f", "g"],
                "users_affected": 2_000_000,
            },
        )
    }
    plain = {"action": make_action_dict(agent_id="test-agent", payload={})}
    claiming_body = client.post("/evaluate", json=claiming, headers=_HEADERS).get_json()
    plain_body = client.post("/evaluate", json=plain, headers=_HEADERS).get_json()
    assert claiming_body["facts_source"] == "unverified_input"
    # No trusted production/scale bonus from self-reported payload facts.
    assert claiming_body["risk_scores"] == plain_body["risk_scores"]
    assert claiming_body["blast_radius"]["affected_systems"] == (
        plain_body["blast_radius"]["affected_systems"]
    )
    assert table_counts(conn) == {t: 0 for t in table_counts(conn)}

    # (c) The verified path: the observation legitimately supplies trusted facts.
    processed = process_github_event(
        svc, policy_set, payload=payload, delivery_id="int-trust-1"
    )
    assert processed.result.facts_source == "connector_observed"
    assert "api" in processed.result.blast_radius.affected_systems
