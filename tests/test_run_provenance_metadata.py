"""The reserved ``voscus.*`` provenance namespace on Runs.

Three keys record where a Run came from. They are **observational only** — never
an input to authorization, policy, lifecycle state, idempotency identity, or
hierarchy validation — which is what makes it acceptable that the server cannot
verify them. Over HTTP it receives one JSON body and genuinely cannot tell an
SDK-set key from a hand-typed one, so the contract records *attested* provenance
and says so, rather than implying a guarantee it cannot keep.

Two properties carry most of the weight here:

**The namespace is closed.** An unrecognised ``voscus.*`` key is refused rather
than stored, so caller metadata cannot homestead the reserved prefix and later be
depended on.

**Provenance is outside idempotency identity.** If it were inside, an SDK upgrade
would turn a client's ordinary retry into a 409. That is asserted directly, and
so is the harder case: a Run written *before* the exclusion existed, whose stored
fingerprint covered the full metadata, must still replay.
"""

from __future__ import annotations

import json

import pytest

from tests.project_provisioning import provision_for_app, provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db.lifecycle_service import (
    LifecycleConflictError,
    SessionRunLifecycleService,
    _fingerprint,
)
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.provenance import (
    ENVIRONMENT_KEY,
    FRAMEWORK_KEY,
    RESERVED_METADATA_KEYS,
    SDK_VERSION_KEY,
    ProvenanceValidationError,
    validate_provenance_metadata,
    without_provenance,
)

PROJECT = "prov"


class ProvenanceConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


def _app():
    app = create_app(ProvenanceConfig)
    provision_for_app(app, project_key=PROJECT, agent_ids=("agent-1",))
    return app


def _headers(operation_key: str):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": PROJECT,
        "Idempotency-Key": operation_key,
    }


def _session(client, tag: str) -> str:
    return client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers(f"s-{tag}"),
    ).get_json()["session_id"]


def _service_env(tmp_path, name="prov.db"):
    conn = connect_db(str(tmp_path / name))
    initialize_db(conn)
    provision_project(conn, project_key=PROJECT, agent_ids=("agent-1",))
    service = SessionRunLifecycleService(conn)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope=PROJECT, agent_name="codex",
        metadata={}, operation_key="prov-session",
    )
    conn.commit()
    return conn, service, session


# --- the closed vocabulary --------------------------------------------------


def test_the_three_reserved_keys_are_accepted_and_stored():
    app = _app()
    client = app.test_client()
    session_id = _session(client, "accepted")
    metadata = {
        SDK_VERSION_KEY: "0.2.0",
        FRAMEWORK_KEY: "openai_agents",
        ENVIRONMENT_KEY: "production",
        "repo": "voscus",
    }
    created = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work", "metadata": metadata},
        headers=_headers("accepted"),
    )
    assert created.status_code == 201, created.get_json()
    assert created.get_json()["metadata"] == metadata


def test_an_unrecognised_reserved_key_is_refused():
    """The namespace is closed, so caller metadata cannot squat the prefix."""
    app = _app()
    client = app.test_client()
    session_id = _session(client, "unknown")
    refused = client.post(
        f"/sessions/{session_id}/runs",
        json={"objective": "work", "metadata": {"voscus.tenant": "acme"}},
        headers=_headers("unknown"),
    )
    assert refused.status_code == 400, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_request"
    assert "not a recognised reserved metadata key" in refused.get_json()["error"]["message"]
    assert app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT COUNT(*) FROM runs"
    ).fetchone()[0] == 0, "a refused request must create nothing"


@pytest.mark.parametrize(
    "metadata,why",
    [
        ({SDK_VERSION_KEY: ""}, "empty string"),
        ({SDK_VERSION_KEY: "x" * 65}, "over length"),
        ({SDK_VERSION_KEY: 7}, "non-string"),
        ({SDK_VERSION_KEY: None}, "null"),
        ({FRAMEWORK_KEY: "Not A Label"}, "spaces and capitals"),
        ({FRAMEWORK_KEY: "x" * 65}, "over length"),
        ({ENVIRONMENT_KEY: "PRODUCTION"}, "uppercase"),
        ({ENVIRONMENT_KEY: "x" * 33}, "over length"),
    ],
)
def test_each_reserved_key_constraint_is_enforced(metadata, why):
    app = _app()
    client = app.test_client()
    session_id = _session(client, f"bad-{why}".replace(" ", "-"))
    refused = client.post(
        f"/sessions/{session_id}/runs",
        json={"objective": "work", "metadata": metadata},
        headers=_headers(f"bad-{why}".replace(" ", "-")),
    )
    assert refused.status_code == 400, (why, refused.get_json())
    assert refused.get_json()["error"]["code"] == "invalid_request"


def test_environment_is_an_open_bounded_label_not_a_closed_enum():
    """Shape is validated; vocabulary is not.

    `development` / `staging` / `production` / `ci` are conventions, not an
    allowlist — real deployments also use `qa`, `sandbox`, `preprod` and
    per-tenant names, and since the field is observational an unrecognised label
    costs nothing.
    """
    app = _app()
    client = app.test_client()
    for index, label in enumerate(["production", "qa", "preprod", "tenant-42", "ci"]):
        session_id = _session(client, f"env-{index}")
        created = client.post(
            f"/sessions/{session_id}/runs",
            json={"objective": "work", "metadata": {ENVIRONMENT_KEY: label}},
            headers=_headers(f"env-{index}"),
        )
        assert created.status_code == 201, (label, created.get_json())
        assert created.get_json()["metadata"][ENVIRONMENT_KEY] == label


# --- label values are single-line, and `$` did not guarantee that -------------


_LABEL_KEYS = [(FRAMEWORK_KEY, "framework"), (ENVIRONMENT_KEY, "environment")]

_VALID_LABELS = ["ci", "tenant-42", "openai_agents"]

# Each of these once had to be refused; only the trailing-newline cases actually
# were not. `re.compile(r"^[a-z0-9._-]+$").match("ci\n")` SUCCEEDS, because `$`
# matches before a final newline as well as at the end of the string -- so a
# newline could be stored in a field documented as a label that is safe to render
# in a report without escaping. `fullmatch` against an unanchored pattern is the
# spelling that means what the docstring always claimed.
_NEWLINE_LABELS = [
    ("ci\n", "trailing"),
    ("openai_agents\n", "trailing"),
    ("\nci", "leading"),
    ("ci\nprod", "embedded"),
]


@pytest.mark.parametrize("key,key_name", _LABEL_KEYS)
@pytest.mark.parametrize("value", _VALID_LABELS)
def test_a_single_line_label_is_accepted_by_the_validator(key, key_name, value):
    """The rule stays permissive for the values it exists to allow."""
    validate_provenance_metadata({key: value})  # must not raise


@pytest.mark.parametrize("key,key_name", _LABEL_KEYS)
@pytest.mark.parametrize("value,where", _NEWLINE_LABELS)
def test_a_label_carrying_a_newline_is_refused_by_the_validator(key, key_name, value, where):
    with pytest.raises(ProvenanceValidationError):
        validate_provenance_metadata({key: value})


@pytest.mark.parametrize("key,key_name", _LABEL_KEYS)
@pytest.mark.parametrize("value,where", _NEWLINE_LABELS)
def test_a_label_carrying_a_newline_is_refused_over_http(key, key_name, value, where):
    """The same rule through the route -- and the refusal leaves no trace.

    Proving both paths matters because the validator is called from the service
    *and* early in the route; a fix applied to only one would still leave the
    other open.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    tag = f"nl-{key_name}-{where}"
    session_id = _session(client, tag)
    audit_before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

    refused = client.post(
        f"/sessions/{session_id}/runs",
        json={"objective": "work", "metadata": {key: value}},
        headers=_headers(tag),
    )

    assert refused.status_code == 400, (key, value, refused.get_json())
    assert refused.get_json()["error"]["code"] == "invalid_request"
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0, (
        "a refused request must create no Run"
    )
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == audit_before, (
        "a refused request must append no audit evidence"
    )


def test_validation_lives_in_the_service_not_only_the_route(tmp_path):
    """A direct service caller must not be able to write what HTTP refuses.

    The route validates for a fast, specific 400, but that is a convenience.
    This is the enforcement point, and it is the reason the validator lives in
    the domain layer rather than in `routes/lifecycle.py`.
    """
    conn, service, session = _service_env(tmp_path)
    try:
        with pytest.raises(ProvenanceValidationError, match="not a recognised"):
            service.start_run(
                session.session_id, agent_id="agent-1", project_scope=PROJECT,
                objective="work", metadata={"voscus.smuggled": "x"},
                operation_key="direct",
            )
        assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    finally:
        conn.close()


def test_ordinary_metadata_is_untouched_by_the_reserved_rules():
    """Only the reserved prefix is governed; everything else passes through."""
    app = _app()
    client = app.test_client()
    session_id = _session(client, "ordinary")
    metadata = {"voscusy": "not reserved", "vosc": 1, "nested": {"a": [1, 2]}}
    created = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work", "metadata": metadata},
        headers=_headers("ordinary"),
    )
    assert created.status_code == 201, created.get_json()
    assert created.get_json()["metadata"] == metadata


# --- provenance is outside idempotency identity -----------------------------


def test_changing_only_provenance_replays_and_never_rewrites_the_stored_value(tmp_path):
    """An SDK upgrade must not turn an ordinary retry into a 409.

    And the stored provenance stays first-write-wins: a replay returns history,
    it does not update it.
    """
    conn, service, session = _service_env(tmp_path)
    try:
        original = {SDK_VERSION_KEY: "0.1.0", "repo": "voscus"}
        run, created = service.start_run(
            session.session_id, agent_id="agent-1", project_scope=PROJECT,
            objective="work", metadata=original, operation_key="upgrade",
        )
        conn.commit()
        assert created
        events_before = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'run_started'"
        ).fetchone()[0]

        upgraded = {SDK_VERSION_KEY: "9.9.9", "repo": "voscus"}
        replayed, created_again = service.start_run(
            session.session_id, agent_id="agent-1", project_scope=PROJECT,
            objective="work", metadata=upgraded, operation_key="upgrade",
        )
        conn.commit()

        assert replayed.run_id == run.run_id
        assert created_again is False
        stored = json.loads(conn.execute(
            "SELECT metadata_json FROM runs WHERE run_id = ?", (run.run_id,),
        ).fetchone()["metadata_json"])
        assert stored[SDK_VERSION_KEY] == "0.1.0", "provenance is first-write-wins"
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'run_started'"
        ).fetchone()[0] == events_before
    finally:
        conn.close()


def test_changing_ordinary_metadata_still_conflicts(tmp_path):
    """The exclusion is narrow: real intent changes are still refused."""
    conn, service, session = _service_env(tmp_path)
    try:
        service.start_run(
            session.session_id, agent_id="agent-1", project_scope=PROJECT,
            objective="work", metadata={"repo": "voscus"}, operation_key="k",
        )
        conn.commit()
        with pytest.raises(LifecycleConflictError):
            service.start_run(
                session.session_id, agent_id="agent-1", project_scope=PROJECT,
                objective="work", metadata={"repo": "something-else"}, operation_key="k",
            )
    finally:
        conn.close()


def test_a_run_stored_with_a_pre_change_fingerprint_still_replays(tmp_path):
    """The compatibility case the fingerprint change would otherwise have broken.

    Reserved keys were unvalidated before this work, so a caller may already have
    sent ``voscus.sdk_version`` — and that Run's stored fingerprint covered the
    FULL metadata. Comparing only the stored value would answer 409 to a retry
    that is byte-for-byte the request which created the row.
    """
    conn, service, session = _service_env(tmp_path)
    try:
        metadata = {SDK_VERSION_KEY: "0.1.0", "repo": "voscus"}
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope=PROJECT,
            objective="work", metadata=metadata, operation_key="legacy",
        )
        conn.commit()

        legacy_fingerprint = _fingerprint(
            "start_run", {
                "session_id": session.session_id, "objective": "work",
                "metadata": dict(metadata),
            },
        )
        assert legacy_fingerprint != conn.execute(
            "SELECT create_fingerprint FROM runs WHERE run_id = ?", (run.run_id,),
        ).fetchone()["create_fingerprint"], "the algorithm must actually differ"
        with conn:
            conn.execute(
                "UPDATE runs SET create_fingerprint = ? WHERE run_id = ?",
                (legacy_fingerprint, run.run_id),
            )

        replayed, created_again = service.start_run(
            session.session_id, agent_id="agent-1", project_scope=PROJECT,
            objective="work", metadata=metadata, operation_key="legacy",
        )
        assert replayed.run_id == run.run_id
        assert created_again is False
    finally:
        conn.close()


def test_a_pre_change_fingerprint_with_different_intent_still_conflicts(tmp_path):
    """The fallback recovers replay; it must not become a blanket amnesty."""
    conn, service, session = _service_env(tmp_path)
    try:
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope=PROJECT,
            objective="work", metadata={SDK_VERSION_KEY: "0.1.0"},
            operation_key="legacy-conflict",
        )
        conn.commit()
        with conn:
            conn.execute(
                "UPDATE runs SET create_fingerprint = 'a-legacy-hash' WHERE run_id = ?",
                (run.run_id,),
            )
        with pytest.raises(LifecycleConflictError):
            service.start_run(
                session.session_id, agent_id="agent-1", project_scope=PROJECT,
                objective="a completely different objective",
                metadata={SDK_VERSION_KEY: "0.1.0"}, operation_key="legacy-conflict",
            )
    finally:
        conn.close()


# --- the pure helpers -------------------------------------------------------


def test_without_provenance_removes_by_key_not_by_prefix():
    """Explicit keys, so an unknown reserved key cannot slip out of identity.

    Stripping everything matching ``voscus.*`` would silently exclude a key the
    validator is meant to reject, letting the two rules cover for each other.
    """
    metadata = {SDK_VERSION_KEY: "1", FRAMEWORK_KEY: "f", ENVIRONMENT_KEY: "ci",
                "voscus.unknown": "kept", "repo": "x"}
    assert without_provenance(metadata) == {"voscus.unknown": "kept", "repo": "x"}


def test_the_reserved_vocabulary_is_exactly_these_three_keys():
    assert set(RESERVED_METADATA_KEYS) == {SDK_VERSION_KEY, FRAMEWORK_KEY, ENVIRONMENT_KEY}


def test_a_version_string_may_carry_characters_a_label_may_not():
    """`sdk_version` is length-capped but not label-shaped: real versions carry
    `+` and `rc`, which the environment/framework token rule forbids."""
    validate_provenance_metadata({SDK_VERSION_KEY: "1.0.0rc1+build.5"})
    with pytest.raises(ProvenanceValidationError):
        validate_provenance_metadata({ENVIRONMENT_KEY: "1.0.0rc1+build.5"})
