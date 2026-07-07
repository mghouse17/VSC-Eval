"""Tests for SoftwareBlastRadius and calculate_software_blast_radius."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError

import pytest

from tests.factories import make_action
from voscus.engine.blast_radius import (
    BLAST_RADIUS_VERSION,
    BlastRadiusError,
    SoftwareBlastRadius,
    calculate_software_blast_radius,
)
from voscus.engine.connector_observation import (
    ConnectorObservation,
    ConnectorObservationError,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_BASE_FIELDS = dict(
    scope="local",
    affected_systems=["github"],
    affected_users=0,
    is_reversible=True,
    recovery_difficulty="trivial",
    recovery_time_minutes=5,
    human_summary="summary",
)


def _make_sbr(**overrides) -> SoftwareBlastRadius:
    return SoftwareBlastRadius(**{**_BASE_FIELDS, **overrides})


# ---------------------------------------------------------------------------
# A — SoftwareBlastRadius construction
# ---------------------------------------------------------------------------


def test_valid_creation_defaults():
    sbr = _make_sbr()
    assert sbr.scope == "local"
    assert sbr.affected_systems == ["github"]
    assert sbr.affected_users == 0
    assert sbr.is_reversible is True
    assert sbr.recovery_difficulty == "trivial"
    assert sbr.recovery_time_minutes == 5
    assert sbr.human_summary == "summary"
    assert sbr.version == BLAST_RADIUS_VERSION
    assert sbr.calculation_source == "heuristic"


def test_valid_creation_explicit_version_and_source():
    sbr = _make_sbr(version="1.0", calculation_source="heuristic")
    assert sbr.version == "1.0"
    assert sbr.calculation_source == "heuristic"


def test_constructor_accepts_future_version():
    sbr = _make_sbr(version="2.0")
    assert sbr.version == "2.0"


def test_invalid_scope_raises():
    with pytest.raises(BlastRadiusError, match="scope"):
        _make_sbr(scope="universe")


def test_non_string_in_affected_systems_raises():
    with pytest.raises(BlastRadiusError, match="affected_systems"):
        _make_sbr(affected_systems=["auth", 42])


def test_negative_affected_users_raises():
    with pytest.raises(BlastRadiusError, match="affected_users"):
        _make_sbr(affected_users=-1)


def test_bool_affected_users_raises():
    with pytest.raises(BlastRadiusError, match="affected_users"):
        _make_sbr(affected_users=True)


def test_non_bool_is_reversible_raises():
    with pytest.raises(BlastRadiusError, match="is_reversible"):
        _make_sbr(is_reversible=1)


def test_invalid_recovery_difficulty_raises():
    with pytest.raises(BlastRadiusError, match="recovery_difficulty"):
        _make_sbr(recovery_difficulty="unknown")


def test_negative_recovery_time_minutes_raises():
    with pytest.raises(BlastRadiusError, match="recovery_time_minutes"):
        _make_sbr(recovery_time_minutes=-1)


def test_bool_recovery_time_minutes_raises():
    with pytest.raises(BlastRadiusError, match="recovery_time_minutes"):
        _make_sbr(recovery_time_minutes=False)


def test_empty_human_summary_raises():
    with pytest.raises(BlastRadiusError, match="human_summary"):
        _make_sbr(human_summary="   ")


def test_invalid_calculation_source_raises():
    with pytest.raises(BlastRadiusError, match="calculation_source"):
        _make_sbr(calculation_source="dependency_graph")


def test_frozen_immutability():
    sbr = _make_sbr()
    with pytest.raises(FrozenInstanceError):
        sbr.scope = "team"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# B — Serialization
# ---------------------------------------------------------------------------


def test_to_dict_is_json_serializable():
    sbr = _make_sbr()
    d = sbr.to_dict()
    dumped = json.dumps(d)
    assert isinstance(dumped, str)
    assert "version" in d
    assert "calculation_source" in d


def test_from_dict_round_trip():
    sbr = _make_sbr()
    assert SoftwareBlastRadius.from_dict(sbr.to_dict()) == sbr


def test_to_json_from_json_round_trip():
    sbr = _make_sbr(scope="team", affected_systems=["auth", "payments"], affected_users=50)
    assert SoftwareBlastRadius.from_json(sbr.to_json()) == sbr


def test_from_dict_missing_required_key_raises():
    d = _make_sbr().to_dict()
    del d["scope"]
    with pytest.raises(BlastRadiusError):
        SoftwareBlastRadius.from_dict(d)


def test_from_dict_unknown_key_raises():
    d = _make_sbr().to_dict()
    d["extra_field"] = "oops"
    with pytest.raises(BlastRadiusError):
        SoftwareBlastRadius.from_dict(d)


def test_from_dict_version_mismatch_raises():
    d = _make_sbr().to_dict()
    d["version"] = "2.0"
    with pytest.raises(BlastRadiusError, match="version"):
        SoftwareBlastRadius.from_dict(d)


def test_to_json_is_deterministic():
    sbr = _make_sbr(scope="organization", affected_systems=["auth", "payments", "infra"])
    assert sbr.to_json() == sbr.to_json()


# ---------------------------------------------------------------------------
# C — Affected systems inference
# ---------------------------------------------------------------------------


def test_services_list_used_directly():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["auth", "payments"])
    result = calculate_software_blast_radius(make_action(), obs)
    assert result.affected_systems == ["auth", "payments"]


def test_services_blank_entries_filtered():
    # TRUST BOUNDARY: ConnectorObservation now rejects blank service entries at construction
    with pytest.raises(ConnectorObservationError, match="services"):
        ConnectorObservation(source="test", services=["auth", "", "   "])


def test_services_all_blank_falls_through_to_file_inference():
    # TRUST BOUNDARY: file inference reads observation.files_changed, never payload
    obs = ConnectorObservation(source="test", files_changed=("services/auth/main.py",))
    result = calculate_software_blast_radius(make_action(), obs)
    assert result.affected_systems == ["auth"]


def test_services_deduplication():
    obs = ConnectorObservation(
        source="test",
        files_changed=("services/auth/a.py", "services/auth/b.py"),
    )
    action = make_action(execution_scope="repository")
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["auth"]


def test_services_are_sorted_deterministically():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["payments", "auth"])
    result = calculate_software_blast_radius(make_action(), obs)
    assert result.affected_systems == ["auth", "payments"]


def test_file_inference_apps_prefix():
    obs = ConnectorObservation(source="test", files_changed=("apps/web/index.ts",))
    action = make_action(execution_scope="local")
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["web"]


def test_file_inference_github_workflows():
    obs = ConnectorObservation(source="test", files_changed=(".github/workflows/build.yml",))
    action = make_action(execution_scope="repository")
    result = calculate_software_blast_radius(action, obs)
    assert "ci" in result.affected_systems


def test_file_inference_infra():
    obs = ConnectorObservation(source="test", files_changed=("infra/terraform/network.tf",))
    action = make_action(execution_scope="local")
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["infra"]


def test_non_string_file_paths_rejected_at_observation_construction():
    # TRUST BOUNDARY: ConnectorObservation validates file path elements at construction —
    # malformed paths never reach the blast-radius engine.
    with pytest.raises(ConnectorObservationError, match="files_changed"):
        ConnectorObservation(source="test", files_changed=(42, None, "infra/main.tf"))  # type: ignore[arg-type]


def test_no_services_no_files_fallback_to_target_system():
    action = make_action(target_system="github", payload={})
    result = calculate_software_blast_radius(action)
    assert result.affected_systems == ["github"]


def test_services_wrong_type_raises():
    # TRUST BOUNDARY: ConnectorObservation now validates services type at construction
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="test", services="auth")  # type: ignore[arg-type]


def test_files_changed_wrong_type_raises():
    # TRUST BOUNDARY: non-tuple files_changed is rejected at observation construction
    with pytest.raises(ConnectorObservationError, match="files_changed"):
        ConnectorObservation(source="test", files_changed="README.md")  # type: ignore[arg-type]


def test_services_wins_over_file_inference():
    # TRUST BOUNDARY: observation.services takes priority over observation file paths
    obs = ConnectorObservation(
        source="test",
        services=["auth"],
        files_changed=("services/payments/main.py",),
    )
    action = make_action(execution_scope="repository")
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["auth"]


def test_observation_files_used_for_system_inference():
    # TRUST BOUNDARY: engine reads observation.files_changed, not payload["files_changed"]
    obs = ConnectorObservation(source="test", files_changed=("services/auth/main.py",))
    action = make_action(payload={"files_changed": ["services/api/main.py"]})
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["auth"]
    assert "api" not in result.affected_systems


def test_payload_only_file_paths_do_not_affect_blast_radius():
    # TRUST BOUNDARY regression: payload paths have ZERO influence, even with no
    # observation at all — there is no payload fallback in the inference chain.
    action = make_action(
        target_system="github",
        payload={"files_changed": ["services/payments/main.py"]},
    )
    result = calculate_software_blast_radius(action)
    assert result.affected_systems == ["github"]

    obs_without_files = ConnectorObservation(source="test")
    result = calculate_software_blast_radius(action, obs_without_files)
    assert result.affected_systems == ["github"]


def test_incomplete_observed_files_cannot_narrow_blast_radius():
    # Exact-result test: incomplete file data may EXPAND the affected set with the
    # repository identifier (target_resource), never the provider (target_system).
    obs = ConnectorObservation(
        source="test",
        files_changed=("services/auth/main.py",),
        files_changed_complete=False,
    )
    action = make_action(target_resource="repo:org/project")
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["auth", "repo:org/project"]


def test_unmatched_observed_files_fall_back_to_repository_resource():
    # Observed files that match no structural rule identify the repository as the
    # affected unit — not the provider "github".
    obs = ConnectorObservation(source="test", files_changed=("README.md",))
    action = make_action(target_system="github", target_resource="repo:org/project")
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["repo:org/project"]


# ---------------------------------------------------------------------------
# D — Scope calculation
# ---------------------------------------------------------------------------


def test_scope_global_execution_scope_is_critical():
    action = make_action(execution_scope="global", payload={})
    result = calculate_software_blast_radius(action)
    assert result.scope == "critical"


def test_scope_observation_critical_true_is_critical():
    # TRUST BOUNDARY: was reading payload["critical"]
    obs = ConnectorObservation(source="test", critical=True)
    action = make_action(execution_scope="local")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "critical"


def test_scope_infra_in_production_is_critical():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["infra"])
    action = make_action(execution_scope="production")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "critical"


def test_scope_production_no_infra_is_organization():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["auth"])
    action = make_action(execution_scope="production")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "organization"


def test_scope_six_services_is_organization():
    # TRUST BOUNDARY: was reading from payload["services"]
    services = [f"svc{i}" for i in range(6)]
    obs = ConnectorObservation(source="test", services=services)
    action = make_action(execution_scope="local")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "organization"


def test_scope_five_services_plus_repository_is_team():
    # TRUST BOUNDARY: was reading from payload["services"]
    services = [f"svc{i}" for i in range(5)]
    obs = ConnectorObservation(source="test", services=services)
    action = make_action(execution_scope="repository")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "team"


def test_scope_two_services_is_team():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["auth", "payments"])
    action = make_action(execution_scope="local")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "team"


def test_scope_one_service_local_is_local():
    action = make_action(
        execution_scope="local",
        target_system="github",
        payload={},
    )
    result = calculate_software_blast_radius(action)
    assert result.scope == "local"


# ---------------------------------------------------------------------------
# E — Users / reversibility / recovery
# ---------------------------------------------------------------------------


def test_users_affected_from_observation():
    # TRUST BOUNDARY: was reading from payload["users_affected"]
    obs = ConnectorObservation(source="test", users_affected=100)
    result = calculate_software_blast_radius(make_action(), obs)
    assert result.affected_users == 100


def test_users_affected_non_int_raises():
    # TRUST BOUNDARY: ConnectorObservation now validates users_affected type at construction
    with pytest.raises(ConnectorObservationError, match="users_affected"):
        ConnectorObservation(source="test", users_affected="many")  # type: ignore[arg-type]


def test_payload_is_reversible_ignored():
    # TRUST BOUNDARY: payload["is_reversible"] is now IGNORED — action.reversibility is authoritative.
    # An agent cannot claim an irreversible action is reversible via payload.
    action = make_action(
        reversibility={"is_reversible": True, "difficulty": "easy"},
        payload={"is_reversible": False},
    )
    result = calculate_software_blast_radius(action)
    assert result.is_reversible is True


def test_observation_is_reversible_non_bool_raises():
    # TRUST BOUNDARY: ConnectorObservation validates is_reversible type at construction
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="test", is_reversible="yes")  # type: ignore[arg-type]


def test_irreversible_action_gives_impossible_difficulty():
    action = make_action(
        reversibility={"is_reversible": False, "difficulty": "irreversible"},
        payload={},
    )
    result = calculate_software_blast_radius(action)
    assert result.recovery_difficulty == "impossible"


def test_local_irreversible_stays_impossible_not_trivial():
    action = make_action(
        execution_scope="local",
        reversibility={"is_reversible": False, "difficulty": "hard"},
        payload={},
    )
    result = calculate_software_blast_radius(action)
    assert result.scope == "local"
    assert result.recovery_difficulty == "impossible"


def test_recovery_time_from_observation_overrides_estimate():
    # TRUST BOUNDARY: was reading from payload["recovery_time_minutes"]
    obs = ConnectorObservation(source="test", recovery_time_minutes=999)
    action = make_action(
        execution_scope="repository",
        reversibility={"is_reversible": True, "difficulty": "easy"},
    )
    result = calculate_software_blast_radius(action, obs)
    assert result.recovery_time_minutes == 999


def test_bool_recovery_time_raises():
    # TRUST BOUNDARY: ConnectorObservation validates recovery_time_minutes type at construction
    with pytest.raises(ConnectorObservationError):
        ConnectorObservation(source="test", recovery_time_minutes=True)  # type: ignore[arg-type]


def test_local_reversible_gives_trivial_difficulty():
    action = make_action(
        execution_scope="local",
        target_system="github",
        reversibility={"is_reversible": True, "difficulty": "easy"},
        payload={},
    )
    result = calculate_software_blast_radius(action)
    assert result.scope == "local"
    assert result.recovery_difficulty == "trivial"


# ---------------------------------------------------------------------------
# F — Summary bound
# ---------------------------------------------------------------------------


def test_summary_ten_systems_all_listed():
    # TRUST BOUNDARY: was reading from payload["services"]
    systems = [f"svc{i}" for i in range(10)]
    obs = ConnectorObservation(source="test", services=systems)
    result = calculate_software_blast_radius(make_action(), obs)
    for svc in systems:
        assert svc in result.human_summary
    assert "(+" not in result.human_summary


def test_summary_eleven_systems_truncated():
    # TRUST BOUNDARY: was reading from payload["services"]
    systems = [f"svc{i:02d}" for i in range(11)]
    obs = ConnectorObservation(source="test", services=systems)
    result = calculate_software_blast_radius(make_action(), obs)
    assert "(+1 more)" in result.human_summary


# ---------------------------------------------------------------------------
# G — Golden cases
# ---------------------------------------------------------------------------


def test_golden_auth_code_change():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["auth"])
    action = make_action(execution_scope="repository")
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "team"
    assert result.affected_systems == ["auth"]
    assert "auth" in result.human_summary
    assert "team" in result.human_summary


def test_golden_global_infra_change():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["infra"])
    action = make_action(
        execution_scope="global",
        reversibility={"is_reversible": False, "difficulty": "irreversible"},
    )
    result = calculate_software_blast_radius(action, obs)
    assert result.scope == "critical"
    assert result.is_reversible is False
    assert "not reversible" in result.human_summary


def test_golden_local_readme_change():
    action = make_action(
        execution_scope="local",
        target_system="github",
        reversibility={"is_reversible": True, "difficulty": "easy"},
        payload={"files_changed": ["README.md"]},
    )
    result = calculate_software_blast_radius(action)
    assert result.scope == "local"
    assert result.recovery_difficulty == "trivial"


def test_golden_irreversible_db_migration():
    # TRUST BOUNDARY: was reading from payload["services"]
    obs = ConnectorObservation(source="test", services=["postgres"])
    action = make_action(
        execution_scope="production",
        reversibility={"is_reversible": False, "difficulty": "irreversible"},
    )
    result = calculate_software_blast_radius(action, obs)
    assert result.recovery_difficulty == "impossible"
    assert "not reversible" in result.human_summary


def test_golden_ci_update():
    obs = ConnectorObservation(
        source="test",
        files_changed=(".github/workflows/build.yml",),
        files_changed_complete=True,
    )
    action = make_action(
        execution_scope="repository",
        reversibility={"is_reversible": True, "difficulty": "easy"},
    )
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["ci"]
    assert result.scope == "team"
    assert result.recovery_difficulty == "easy"


def test_golden_infra_terraform_global():
    obs = ConnectorObservation(
        source="test",
        files_changed=("infra/terraform/network.tf",),
        files_changed_complete=True,
    )
    action = make_action(
        execution_scope="global",
        reversibility={"is_reversible": True, "difficulty": "hard"},
    )
    result = calculate_software_blast_radius(action, obs)
    assert result.affected_systems == ["infra"]
    assert result.scope == "critical"


# ---------------------------------------------------------------------------
# H — Error type
# ---------------------------------------------------------------------------


def test_affected_users_none_is_valid_and_round_trips():
    # None = unknown user impact — a first-class value, distinct from trusted zero.
    sbr = _make_sbr(affected_users=None, human_summary="Estimated affected users: unknown.")
    assert sbr.affected_users is None
    restored = SoftwareBlastRadius.from_dict(sbr.to_dict())
    assert restored == sbr
    assert restored.affected_users is None


def test_unknown_users_reported_as_none_not_zero():
    # No observation → the result reports unknown, never a claimed zero.
    result = calculate_software_blast_radius(make_action())
    assert result.affected_users is None
    assert "Estimated affected users: unknown" in result.human_summary


def test_affected_users_compat_zero_null_and_missing():
    # Historical 0 (trusted zero) deserializes; null (unknown) deserializes;
    # a missing key still violates the schema contract.
    base = _make_sbr().to_dict()

    zero = dict(base, affected_users=0)
    assert SoftwareBlastRadius.from_dict(zero).affected_users == 0

    null = dict(base, affected_users=None)
    assert SoftwareBlastRadius.from_dict(null).affected_users is None

    missing = dict(base)
    del missing["affected_users"]
    with pytest.raises(BlastRadiusError, match="affected_users"):
        SoftwareBlastRadius.from_dict(missing)


def test_blast_radius_error_is_value_error():
    assert issubclass(BlastRadiusError, ValueError)


def test_non_action_input_raises_blast_radius_error():
    with pytest.raises(BlastRadiusError, match="Action"):
        calculate_software_blast_radius({"action_type": "code_write"})  # type: ignore[arg-type]
