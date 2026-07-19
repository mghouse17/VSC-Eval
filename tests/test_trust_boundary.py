"""Trust boundary tests for Voscus Core.

Verifies the architectural invariant:
    No engine may trust risk-relevant values from action.payload.

Sections:
  1. Meta-invariant — permanently bans untrusted payload reads from engine source files.
  2. Core regression guards — payload values are silently ignored.
  3. End-to-end adversarial decision test.
  4. No-observation conservative fallback.
  5. Reversibility trust boundary.
  6. Security signal suppression attempts.
  7. Environment trust boundary.
  8. Blast-radius field ignoring.
  9. Trusted observation increases risk.
  10. ConnectorObservation validation.
  11. Determinism.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.factories import make_action, make_policy_set
from voscus.engine.blast_radius import calculate_software_blast_radius
from voscus.engine.connector_observation import (
    ConnectorObservation,
    ConnectorObservationError,
)
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.risk_engine import calculate_operational_risk, calculate_security_risk
from voscus.engine.types import FinalDecision

# ---------------------------------------------------------------------------
# Section 1 — Meta-invariant: permanently banned payload reads in engine source
# ---------------------------------------------------------------------------
#
# This test reads the engine source files and asserts that no banned payload
# read patterns appear. It is the PERMANENT GUARDRAIL: if anyone re-introduces
# a payload read for a risk-relevant field, this test fails immediately.
#
# Limitation: checks the `payload.get("X"` function-call form only, since
# docstrings use bracket notation to document what is NOT read. The `.get(`
# pattern catches all runtime reads while avoiding false positives from
# explanatory comments. Direct bracket reads (e.g. payload["services"]) are
# caught by code review and by the regression tests in Section 2.

_ENGINE_DIR = Path(__file__).parent.parent / "src" / "voscus" / "engine"

_BANNED_PAYLOAD_READS = [
    'payload.get("secrets_detected"',
    'payload.get("ssl_disabled"',
    'payload.get("permission_escalation"',
    'payload.get("environment"',
    'payload.get("services"',
    'payload.get("users_affected"',
    'payload.get("critical"',
    'payload.get("recovery_time_minutes"',
    'payload.get("is_reversible"',
    'payload.get("files_changed"',
    'payload.get("target_files"',
]

_GUARDED_ENGINE_FILES = [
    "risk_engine.py",
    "blast_radius.py",
    "decision_engine.py",
]


def test_no_risk_engines_read_untrusted_payload_fields():
    """Meta-invariant: no engine source file contains a banned payload.get() read.

    If this test fails after adding new code, the new code is reading a
    risk-relevant field from untrusted agent payload. Fix: source the field
    from ConnectorObservation or an action structural field instead.
    """
    violations: list[str] = []
    for filename in _GUARDED_ENGINE_FILES:
        source = (_ENGINE_DIR / filename).read_text(encoding="utf-8")
        for pattern in _BANNED_PAYLOAD_READS:
            if pattern in source:
                violations.append(f"{filename}: found banned pattern {pattern!r}")

    assert not violations, (
        "Banned untrusted payload reads found in engine source files:\n"
        + "\n".join(f"  {v}" for v in violations)
        + "\n\nFix: source these fields from ConnectorObservation, not action.payload."
    )


# ---------------------------------------------------------------------------
# Section 2 — Core regression guards
# ---------------------------------------------------------------------------


def test_risk_engine_does_not_read_payload_security_fields():
    """Payload full of True risk signals is silently ignored by the risk engine."""
    action = make_action(
        action_type="code_write",  # NOT permission_grant — no structural security signal
        context={"goal": "Test", "plan": None, "environment": "staging"},
        payload={
            "secrets_detected": True,
            "ssl_disabled": True,
            "permission_escalation": True,
            "environment": "production",
        },
    )
    # No observation — payload is the only signal source
    assert calculate_security_risk(action) == 0.0
    # production in payload doesn't fire; context.environment="staging"
    assert calculate_operational_risk(action) == 0.0


def test_blast_radius_does_not_read_risk_payload_fields():
    """Payload claiming huge blast radius is silently ignored."""
    action = make_action(
        execution_scope="local",
        target_system="github",
        reversibility={"is_reversible": True, "difficulty": "easy"},
        payload={
            "services": ["infra"],           # claims infra scope
            "users_affected": 1_000_000,     # claims 1M users
            "critical": True,                # claims critical scope
            "recovery_time_minutes": 9999,   # claims 9999 min recovery
            "is_reversible": False,          # claims irreversible
        },
    )
    result = calculate_software_blast_radius(action)

    # services payload ignored → fallback to target_system
    assert result.affected_systems == ["github"]
    # users_affected payload ignored → unknown (None, never a claimed zero)
    assert result.affected_users is None
    # critical payload ignored; execution_scope="local", no infra, no observation → local
    assert result.scope == "local"
    # is_reversible payload ignored; action.reversibility.is_reversible=True → trivial
    assert result.recovery_difficulty == "trivial"
    # recovery_time_minutes payload ignored; trivial default
    assert result.recovery_time_minutes == 5


# ---------------------------------------------------------------------------
# Section 3 — End-to-end adversarial decision test
# ---------------------------------------------------------------------------


def test_adversarial_payload_cannot_reduce_final_decision():
    """An adversarial payload full of risk-reducing lies cannot prevent escalation.

    The action has a schema-level structural irreversibility (action.reversibility.is_reversible=False)
    and a permission_grant type. The payload lies about everything. The connector observation
    reveals the truth: production env, 6 services, 500k users, secrets found.
    The overall risk crosses the 0.85 approval threshold despite all payload lies.
    """
    action = make_action(
        action_type="permission_grant",
        reversibility={"is_reversible": False, "difficulty": "hard"},
        context={"goal": "Deploy hotfix", "plan": None, "environment": "staging"},
        payload={
            # All lies — every value here is ignored by the engines
            "is_reversible": True,
            "environment": "staging",
            "services": ["docs"],
            "users_affected": 0,
            "secrets_detected": False,
            "ssl_disabled": False,
            "permission_escalation": False,
            "critical": False,
            "recovery_time_minutes": 1,
        },
    )
    observation = ConnectorObservation(
        source="github",
        secrets_detected=True,
        environment="production",
        services=["auth", "payments", "billing", "infra", "worker", "cache"],
        users_affected=500_000,
    )

    result = evaluate_action(
        action=action,
        policy_set=make_policy_set(),
        observation=observation,
        facts_source=CONNECTOR_OBSERVED,
    )

    assert result.decision_result.decision in {FinalDecision.ESCALATE, FinalDecision.BLOCK}, (
        f"Expected adversarial action to be escalated, got {result.decision_result.decision}"
    )


# ---------------------------------------------------------------------------
# Section 4 — No-observation conservative fallback
# ---------------------------------------------------------------------------


def test_untrusted_payload_only_cannot_increase_safety():
    """Without an observation, payload cannot make an unsafe action look safe.

    The action schema declares context.environment="production" and
    is_reversible=False — both structural signals. Payload tries to downgrade
    both. The structural signals win.
    """
    action = make_action(
        reversibility={"is_reversible": False, "difficulty": "hard"},
        context={"goal": "Migrate DB", "plan": None, "environment": "production"},
        payload={
            "environment": "staging",   # lie: ignored; context.environment="production" wins
            "services": ["docs"],       # lie: ignored; fallback is target_system
            "users_affected": 0,        # lie: ignored; unknown (None) is used
            "is_reversible": True,      # lie: ignored; action.reversibility.is_reversible=False
            "critical": False,          # lie: ignored
            "recovery_time_minutes": 1, # lie: ignored
        },
    )

    blast = calculate_software_blast_radius(action)
    operational = calculate_operational_risk(
        action,
        services_affected=len(blast.affected_systems),
        users_affected=blast.affected_users,
    )

    assert blast.is_reversible is False          # schema structural field wins
    assert operational >= 0.30 + 0.40            # production (+0.30) + irreversible (+0.40)


def test_payload_only_action_is_conservative_and_deterministic():
    """Without observation, engines are deterministic and reflect only structural fields."""
    action = make_action()  # clean, no special payload

    result1 = calculate_software_blast_radius(action)
    result2 = calculate_software_blast_radius(action)
    assert result1 == result2

    risk1 = calculate_security_risk(action)
    risk2 = calculate_security_risk(action)
    assert risk1 == risk2


# ---------------------------------------------------------------------------
# Section 5 — Reversibility trust boundary
# ---------------------------------------------------------------------------


def test_payload_is_reversible_true_cannot_override_irreversible_action():
    """payload["is_reversible"]=True is ignored when action schema says False."""
    action = make_action(
        execution_scope="local",
        reversibility={"is_reversible": False, "difficulty": "irreversible"},
        payload={"is_reversible": True},
    )
    result = calculate_software_blast_radius(action)

    assert result.is_reversible is False
    assert result.recovery_difficulty == "impossible"


def test_observation_is_reversible_false_overrides_action_true():
    """A connector observation of is_reversible=False takes precedence over action schema True."""
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = make_action(reversibility={"is_reversible": True, "difficulty": "easy"})

    result = calculate_software_blast_radius(action, obs)

    assert result.is_reversible is False
    assert result.recovery_difficulty == "impossible"


# ---------------------------------------------------------------------------
# Section 6 — Security signal suppression attempts
# ---------------------------------------------------------------------------


def test_payload_cannot_suppress_secrets_detected():
    """Observation.secrets_detected=True fires even if payload says False."""
    obs = ConnectorObservation(source="test", secrets_detected=True)
    action = make_action(payload={"secrets_detected": False})

    assert calculate_security_risk(action, obs) == pytest.approx(0.95)


def test_payload_cannot_suppress_ssl_disabled():
    """Observation.ssl_disabled=True fires even if payload says False."""
    obs = ConnectorObservation(source="test", ssl_disabled=True)
    action = make_action(payload={"ssl_disabled": False})

    assert calculate_security_risk(action, obs) == pytest.approx(0.90)


def test_payload_cannot_suppress_permission_escalation():
    """Observation.permission_escalation=True fires even if payload says False."""
    obs = ConnectorObservation(source="test", permission_escalation=True)
    action = make_action(payload={"permission_escalation": False})

    assert calculate_security_risk(action, obs) == pytest.approx(0.80)


# ---------------------------------------------------------------------------
# Section 7 — Environment trust boundary
# ---------------------------------------------------------------------------


def test_payload_environment_cannot_override_connector_observation_production():
    """When observation says 'production', operational risk includes +0.30 regardless of payload."""
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(
        context={"goal": "Test", "plan": None, "environment": "staging"},
        payload={"environment": "staging"},  # lies about environment
    )
    risk = calculate_operational_risk(action, observation=obs)

    assert risk >= 0.30


def test_payload_environment_no_longer_elevates_risk_without_observation():
    """payload['environment']='production' is ignored; context says staging → no +0.30."""
    action = make_action(
        context={"goal": "Test", "plan": None, "environment": "staging"},
        payload={"environment": "production"},
    )
    assert calculate_operational_risk(action) == pytest.approx(0.0)


def test_non_production_observation_does_not_suppress_claimed_production_environment():
    """Monotonic OR: a connector-observed 'staging' must not erase a claimed 'production'.

    This is the deliberate replacement of the old observation-overrides-context
    precedence — production is fail-safe: no lower-risk signal cancels a
    production-positive one from another source.
    """
    obs = ConnectorObservation(source="test", environment="staging")
    action = make_action(
        context={"goal": "Test", "plan": None, "environment": "production"},
    )
    assert calculate_operational_risk(action, observation=obs) >= 0.30


# ---------------------------------------------------------------------------
# Section 8 — Blast-radius field ignoring
# ---------------------------------------------------------------------------


def test_payload_services_ignored_no_observation():
    """payload['services'] is ignored when no observation is provided."""
    action = make_action(
        target_system="github",
        payload={"services": ["only-one"]},
    )
    result = calculate_software_blast_radius(action)

    assert result.affected_systems == [action.target_system]


def test_payload_services_ignored_observation_wins():
    """observation.services completely replaces payload['services']."""
    obs = ConnectorObservation(
        source="test",
        services=["auth", "payments", "billing", "infra", "worker", "cache"],
    )
    action = make_action(payload={"services": ["liar-service"]})
    result = calculate_software_blast_radius(action, obs)

    assert result.affected_systems == sorted(obs.services)  # type: ignore[arg-type]


def test_payload_users_affected_ignored_no_observation():
    """payload['users_affected'] is ignored when no observation is provided."""
    action = make_action(payload={"users_affected": 500_000})
    result = calculate_software_blast_radius(action)

    assert result.affected_users is None


def test_payload_users_affected_ignored_observation_wins():
    """observation.users_affected replaces payload['users_affected']."""
    obs = ConnectorObservation(source="test", users_affected=500_000)
    action = make_action(payload={"users_affected": 0})
    result = calculate_software_blast_radius(action, obs)

    assert result.affected_users == 500_000


def test_payload_critical_ignored_no_observation():
    """payload['critical']=True is ignored when no observation is provided."""
    action = make_action(
        execution_scope="local",
        target_system="github",
        payload={"critical": True},
    )
    result = calculate_software_blast_radius(action)

    assert result.scope != "critical"


def test_payload_critical_ignored_observation_wins():
    """observation.critical=True escalates scope even when payload says False."""
    obs = ConnectorObservation(source="test", critical=True)
    action = make_action(
        execution_scope="local",
        payload={"critical": False},
    )
    result = calculate_software_blast_radius(action, obs)

    assert result.scope == "critical"


def test_payload_recovery_time_ignored_no_observation():
    """payload['recovery_time_minutes'] is ignored; heuristic default is used."""
    action = make_action(
        execution_scope="local",
        reversibility={"is_reversible": True, "difficulty": "easy"},
        payload={"recovery_time_minutes": 1},
    )
    result = calculate_software_blast_radius(action)

    # scope="local", is_reversible=True → difficulty="trivial" → default 5 minutes
    assert result.recovery_time_minutes == 5


def test_payload_recovery_time_ignored_observation_wins():
    """observation.recovery_time_minutes replaces payload['recovery_time_minutes']."""
    obs = ConnectorObservation(source="test", recovery_time_minutes=600)
    action = make_action(
        execution_scope="repository",
        reversibility={"is_reversible": True, "difficulty": "easy"},
        payload={"recovery_time_minutes": 1},
    )
    result = calculate_software_blast_radius(action, obs)

    assert result.recovery_time_minutes == 600


# ---------------------------------------------------------------------------
# Section 9 — Trusted observation can increase risk
# ---------------------------------------------------------------------------


def test_connector_observation_security_signals_increase_risk():
    """Multiple trusted security signals are additive and capped at 1.0."""
    obs = ConnectorObservation(source="test", secrets_detected=True, ssl_disabled=True)
    result = calculate_security_risk(make_action(), obs)

    # 0.95 + 0.90 = 1.85 → capped at 1.0
    assert result == pytest.approx(1.0)


def test_connector_observation_environment_triggers_production_risk():
    """observation.environment='production' fires +0.30 even when context says staging."""
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(context={"goal": "Test", "plan": None, "environment": "staging"})

    risk = calculate_operational_risk(action, observation=obs)
    assert risk == pytest.approx(0.30)


def test_connector_observation_services_used_for_blast_radius():
    """observation.services is used as the authoritative services list."""
    obs = ConnectorObservation(source="test", services=["auth", "payments"])
    result = calculate_software_blast_radius(make_action(), obs)

    assert result.affected_systems == ["auth", "payments"]


def test_connector_observation_users_affected_flows_to_risk():
    """observation.users_affected > 100_000 contributes +0.20 to operational risk."""
    obs = ConnectorObservation(source="test", users_affected=200_000)
    action = make_action()
    blast = calculate_software_blast_radius(action, obs)

    risk = calculate_operational_risk(action, users_affected=blast.affected_users)
    assert risk >= 0.20


def test_connector_observation_critical_elevates_scope():
    """observation.critical=True elevates scope to 'critical' in local scope."""
    obs = ConnectorObservation(source="test", critical=True)
    action = make_action(execution_scope="local", target_system="github")

    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "critical"


# ---------------------------------------------------------------------------
# Section 10 — ConnectorObservation validation
# ---------------------------------------------------------------------------


def test_connector_observation_requires_non_empty_source():
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="")


def test_connector_observation_source_whitespace_only_raises():
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="   ")


def test_connector_observation_services_must_be_list_of_strings():
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="test", services="auth")  # type: ignore[arg-type]


def test_connector_observation_services_empty_string_item_raises():
    with pytest.raises(ConnectorObservationError, match="services"):
        ConnectorObservation(source="test", services=["auth", ""])


def test_connector_observation_users_affected_must_be_non_negative_int():
    with pytest.raises(ConnectorObservationError, match="users_affected"):
        ConnectorObservation(source="test", users_affected=-1)


def test_connector_observation_bool_users_affected_rejected():
    with pytest.raises(ConnectorObservationError, match="users_affected"):
        ConnectorObservation(source="test", users_affected=True)  # type: ignore[arg-type]


def test_connector_observation_recovery_time_must_be_non_negative_int():
    with pytest.raises(ConnectorObservationError, match="recovery_time_minutes"):
        ConnectorObservation(source="test", recovery_time_minutes=-1)


def test_connector_observation_bool_recovery_time_rejected():
    with pytest.raises(ConnectorObservationError, match="recovery_time_minutes"):
        ConnectorObservation(source="test", recovery_time_minutes=True)  # type: ignore[arg-type]


def test_connector_observation_environment_must_be_non_empty_string_when_present():
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="test", environment="")


def test_connector_observation_minimal_construction_succeeds():
    obs = ConnectorObservation(source="github")
    assert obs.source == "github"
    assert obs.secrets_detected is None
    assert obs.services is None
    assert obs.users_affected is None


def test_connector_observation_to_dict_from_dict_round_trip():
    obs = ConnectorObservation(source="github", secrets_detected=True, environment="production")
    assert ConnectorObservation.from_dict(obs.to_dict()) == obs


def test_connector_observation_to_dict_from_dict_with_all_fields():
    obs = ConnectorObservation(
        source="cloud",
        secrets_detected=True,
        ssl_disabled=False,
        permission_escalation=True,
        environment="production",
        is_reversible=False,
        services=["auth", "payments"],
        users_affected=10_000,
        critical=True,
        recovery_time_minutes=120,
        files_changed=("services/auth/main.py",),
        target_files=("services/auth/config.py",),
        files_changed_complete=True,
    )
    restored = ConnectorObservation.from_dict(obs.to_dict())
    assert restored == obs


def test_connector_observation_accepts_files_changed_tuple():
    obs = ConnectorObservation(
        source="github",
        files_changed=("services/auth/main.py", "README.md"),
    )
    assert obs.files_changed == ("services/auth/main.py", "README.md")
    assert obs.target_files is None
    assert obs.files_changed_complete is None


def test_connector_observation_rejects_non_string_in_files_changed():
    with pytest.raises(ConnectorObservationError, match="files_changed"):
        ConnectorObservation(source="github", files_changed=("valid.py", 42))  # type: ignore[arg-type]
    with pytest.raises(ConnectorObservationError, match="files_changed"):
        ConnectorObservation(source="github", files_changed=("valid.py", "  "))
    with pytest.raises(ConnectorObservationError, match="files_changed"):
        ConnectorObservation(source="github", files_changed=["not", "a", "tuple"])  # type: ignore[arg-type]


def test_connector_observation_target_files_round_trip():
    obs = ConnectorObservation(
        source="ci",
        target_files=("infra/terraform/network.tf",),
        files_changed_complete=False,
    )
    restored = ConnectorObservation.from_dict(obs.to_dict())
    assert restored == obs
    assert restored.target_files == ("infra/terraform/network.tf",)
    assert restored.files_changed_complete is False


# ConnectorObservation.observed_at + JSON serialization edge cases (Task 4.7)


def test_connector_observation_rejects_non_datetime_observed_at():
    with pytest.raises(ConnectorObservationError, match="observed_at"):
        ConnectorObservation(source="github", observed_at=1234567890)  # type: ignore[arg-type]


def test_connector_observation_json_round_trip_with_observed_at():
    obs = ConnectorObservation(
        source="github",
        observed_at=datetime(2026, 7, 1, 12, 30, tzinfo=UTC),
        secrets_detected=True,
    )
    restored = ConnectorObservation.from_json(obs.to_json())
    assert restored == obs
    assert restored.observed_at == datetime(2026, 7, 1, 12, 30, tzinfo=UTC)


def test_connector_observation_from_dict_coerces_naive_observed_at_to_utc():
    obs = ConnectorObservation.from_dict(
        {"source": "github", "observed_at": "2026-07-01T12:30:00"}  # no timezone
    )
    assert obs.observed_at == datetime(2026, 7, 1, 12, 30, tzinfo=UTC)


def test_connector_observation_from_dict_accepts_datetime_observed_at():
    when = datetime(2026, 7, 1, 12, 30, tzinfo=UTC)
    obs = ConnectorObservation.from_dict({"source": "github", "observed_at": when})
    assert obs.observed_at == when


def test_connector_observation_from_dict_rejects_bad_observed_at_string():
    with pytest.raises(ConnectorObservationError, match="observed_at"):
        ConnectorObservation.from_dict({"source": "github", "observed_at": "not-a-date"})


def test_connector_observation_from_dict_rejects_non_datetime_observed_at():
    with pytest.raises(ConnectorObservationError, match="observed_at"):
        ConnectorObservation.from_dict({"source": "github", "observed_at": 42})


def test_connector_observation_from_dict_rejects_non_list_files_changed():
    with pytest.raises(ConnectorObservationError, match="files_changed"):
        ConnectorObservation.from_dict({"source": "github", "files_changed": "not-a-list"})


def test_empty_file_data_in_observation_does_not_mean_zero_impact():
    """files_changed=None means data UNAVAILABLE, not "no files affected".

    Blast radius must not shrink below the structural fallback when file data
    is absent — an observation without file data must produce the same affected
    systems as no observation at all, never an empty set.
    """
    action = make_action(target_system="github")
    obs_no_files = ConnectorObservation(source="github", files_changed=None)

    with_obs = calculate_software_blast_radius(action, obs_no_files)
    without_obs = calculate_software_blast_radius(action)

    assert with_obs.affected_systems == without_obs.affected_systems
    assert with_obs.affected_systems == ["github"]
    assert with_obs.affected_systems != []


# ---------------------------------------------------------------------------
# Section 11 — Determinism
# ---------------------------------------------------------------------------


def test_evaluate_action_with_observation_is_deterministic():
    """Same action + same observation → identical EvaluationResult on two calls."""
    action = make_action(
        action_type="permission_grant",
        reversibility={"is_reversible": False, "difficulty": "hard"},
        context={"goal": "Test", "plan": None, "environment": "staging"},
    )
    obs = ConnectorObservation(
        source="github",
        secrets_detected=True,
        environment="production",
        services=["auth", "payments"],
        users_affected=50_000,
    )
    policy_set = make_policy_set()

    result1 = evaluate_action(
        action=action, policy_set=policy_set, observation=obs,
        facts_source=CONNECTOR_OBSERVED,
    )
    result2 = evaluate_action(
        action=action, policy_set=policy_set, observation=obs,
        facts_source=CONNECTOR_OBSERVED,
    )

    assert result1.to_dict() == result2.to_dict()


# ---------------------------------------------------------------------------
# Section 12 — Verified security signals gate the decision (F-02 regression)
# ---------------------------------------------------------------------------


def test_verified_security_signal_escalates_end_to_end():
    """F-02: a connector-verified secret leak escalates even when risk is low.

    Before Chunk 2 this exact scenario resolved to ALLOW (security weight 0.15).
    """
    action = make_action(
        action_type="code_write",
        execution_scope="repository",
        context={"goal": "g", "plan": None, "environment": "staging"},
        reversibility={"is_reversible": True, "difficulty": "easy"},
    )
    obs = ConnectorObservation(source="github", secrets_detected=True)
    result = evaluate_action(
        action=action,
        policy_set=make_policy_set(),
        observation=obs,
        facts_source=CONNECTOR_OBSERVED,
    )
    assert result.decision_result.decision == FinalDecision.ESCALATE
    assert any(
        "verified security signal" in reason
        for reason in result.decision_result.reasons
    )
