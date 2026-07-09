"""Tests for the `voscus evaluate` CLI command."""

from __future__ import annotations

import json
import logging
from unittest.mock import patch

import pytest

from tests.factories import make_action_dict
from voscus import cli
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.risk_engine import RiskEngineError

_CLI_POLICY = "tests/fixtures/policies/evaluate_cli.yaml"


def _write_action_json(tmp_path, filename="action.json", **overrides):
    action = make_action_dict(agent_id="test-agent", **overrides)
    path = tmp_path / filename
    path.write_text(json.dumps(action), encoding="utf-8")
    return path


def _run(capsys, argv):
    """Invoke cli.main(argv) directly, returning (exit_code, stdout, stderr)."""
    exit_code = cli.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def _evaluate_argv(action_path, *extra, policy=_CLI_POLICY):
    argv = ["evaluate", "--action-json", str(action_path)]
    if policy is not None:
        argv += ["--policy", policy]
    return argv + list(extra)


# ---------------------------------------------------------------------------
# Success
# ---------------------------------------------------------------------------


def test_cli_evaluate_valid_action_prints_decision(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    code, out, _ = _run(capsys, _evaluate_argv(path))
    assert "Decision: ALLOW" in out
    assert code == 0


def test_cli_evaluate_valid_action_returns_zero(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    code, _, _ = _run(capsys, _evaluate_argv(path))
    assert code == 0


def test_cli_evaluate_sets_unverified_facts_source(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    _, out, _ = _run(capsys, _evaluate_argv(path))
    assert "Facts Source: unverified_input" in out


def test_cli_evaluate_prints_risk_scores_blast_radius_and_explanation(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    _, out, _ = _run(capsys, _evaluate_argv(path))
    assert "Risk Scores:" in out
    assert "Blast Radius:" in out
    assert "Explanation:" in out
    assert "Triggered Rules:\n  - none" in out


def test_cli_evaluate_block_or_escalate_still_returns_zero(tmp_path, capsys):
    # data_mutate -> engine action-type escalation floor -> ESCALATE, exit 0.
    path = _write_action_json(tmp_path, action_type="data_mutate")
    code, out, _ = _run(capsys, _evaluate_argv(path))
    assert "Decision: ESCALATE" in out
    assert code == 0


def test_cli_evaluate_prints_triggered_rule_when_policy_matches(tmp_path, capsys):
    path = _write_action_json(
        tmp_path, action_type="config_change", target_system="sandbox"
    )
    code, out, _ = _run(capsys, _evaluate_argv(path))
    assert code == 0
    assert "Decision: ESCALATE" in out
    assert "Triggered Rules:\n  - escalate-sandbox-config" in out


# ---------------------------------------------------------------------------
# Action JSON forms
# ---------------------------------------------------------------------------


def test_cli_evaluate_accepts_bare_action_json(tmp_path, capsys):
    action = make_action_dict(agent_id="test-agent")
    path = tmp_path / "bare.json"
    path.write_text(json.dumps(action), encoding="utf-8")  # root IS the action
    code, out, _ = _run(capsys, _evaluate_argv(path))
    assert code == 0
    assert "Decision: ALLOW" in out


def test_cli_evaluate_accepts_wrapped_action_json(tmp_path, capsys):
    action = make_action_dict(agent_id="test-agent")
    path = tmp_path / "wrapped.json"
    path.write_text(json.dumps({"action": action}), encoding="utf-8")
    code, out, _ = _run(capsys, _evaluate_argv(path))
    assert code == 0
    assert "Decision: ALLOW" in out


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def test_cli_evaluate_missing_action_json_argument_returns_usage_error():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["evaluate"])
    assert exc_info.value.code == 2


def test_cli_evaluate_missing_file_returns_exit_2(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.json"
    code, _, err = _run(capsys, _evaluate_argv(missing))
    assert code == 2
    assert "cannot read action JSON file" in err


def test_cli_evaluate_malformed_json_returns_exit_2(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{", encoding="utf-8")
    code, _, err = _run(capsys, _evaluate_argv(path))
    assert code == 2
    assert "invalid action JSON" in err


def test_cli_evaluate_non_object_json_returns_exit_2(tmp_path, capsys):
    path = tmp_path / "array.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    code, _, err = _run(capsys, _evaluate_argv(path))
    assert code == 2
    assert "invalid action JSON" in err


def test_cli_evaluate_invalid_action_schema_returns_exit_2(tmp_path, capsys):
    # action_type validation happens in Action.__post_init__, so an invalid
    # value can't survive make_action_dict() (it would raise immediately at
    # test-data-construction time) — mutate a VALID dict after serialization
    # to get genuinely invalid JSON on disk, the way a hand-authored file could be.
    action = make_action_dict(agent_id="test-agent")
    action["action_type"] = "not-a-real-type"
    path = tmp_path / "invalid_schema.json"
    path.write_text(json.dumps(action), encoding="utf-8")
    code, _, err = _run(capsys, _evaluate_argv(path))
    assert code == 2
    assert "invalid action JSON" in err


def test_cli_evaluate_invalid_utf8_json_returns_exit_2(tmp_path, capsys):
    path = tmp_path / "bad_encoding.json"
    path.write_bytes(b"\xff\xfe\x00action")
    code, _, err = _run(capsys, _evaluate_argv(path))
    assert code == 2
    assert "invalid action JSON" in err


# ---------------------------------------------------------------------------
# Trust boundary
# ---------------------------------------------------------------------------


def test_cli_evaluate_does_not_accept_client_facts_source(tmp_path, capsys):
    action = make_action_dict(agent_id="test-agent")
    path = tmp_path / "wrapped_with_extra.json"
    path.write_text(
        json.dumps({"action": action, "facts_source": "connector_observed"}),
        encoding="utf-8",
    )
    code, _, err = _run(capsys, _evaluate_argv(path))
    assert code == 2
    assert "invalid action JSON" in err


def test_cli_evaluate_does_not_create_connector_observation(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    captured: dict = {}

    def fake_evaluate(*, action, policy_set, observation, facts_source):
        captured["observation"] = observation
        captured["facts_source"] = facts_source
        return evaluate_action(
            action=action, policy_set=policy_set,
            observation=observation, facts_source=facts_source,
        )

    with patch("voscus.cli.evaluate_action", side_effect=fake_evaluate):
        code, _, _ = _run(capsys, _evaluate_argv(path))

    assert code == 0
    assert captured["observation"] is None
    assert captured["facts_source"] == "unverified_input"


def test_cli_evaluate_payload_only_blast_radius_claims_are_not_authoritative(tmp_path, capsys):
    baseline_path = _write_action_json(tmp_path, filename="baseline.json", payload={})
    claims_path = _write_action_json(
        tmp_path,
        filename="claims.json",
        payload={
            "users_affected": 500_000,
            "critical": True,
            "affected_systems": ["payments"],
        },
    )

    _, baseline_out, _ = _run(capsys, _evaluate_argv(baseline_path, "--json"))
    _, claims_out, _ = _run(capsys, _evaluate_argv(claims_path, "--json"))

    baseline_blast_radius = json.loads(baseline_out)["blast_radius"]
    claims_blast_radius = json.loads(claims_out)["blast_radius"]
    assert claims_blast_radius == baseline_blast_radius


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


def test_cli_evaluate_engine_failure_returns_exit_1_without_leaking_exception(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    marker = "secret-internal-token-xyz"
    with patch("voscus.cli.evaluate_action", side_effect=RiskEngineError(marker)):
        code, out, err = _run(capsys, _evaluate_argv(path))
    assert code == 1
    assert "action could not be evaluated" in err
    assert marker not in out
    assert marker not in err


def test_cli_evaluate_policy_loading_failure_returns_exit_1(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    missing_policy = str(tmp_path / "no-such-policy.yaml")
    code, _, err = _run(capsys, _evaluate_argv(path, policy=missing_policy))
    assert code == 1
    assert err.strip() == "error: policy could not be loaded"


def test_cli_evaluate_unexpected_error_returns_exit_1_without_leaking_exception(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    marker = "unexpected-internal-detail"
    with patch("voscus.cli.evaluate_action", side_effect=RuntimeError(marker)):
        code, out, err = _run(capsys, _evaluate_argv(path))
    assert code == 1
    assert marker not in out
    assert marker not in err


# ---------------------------------------------------------------------------
# JSON mode
# ---------------------------------------------------------------------------


def test_cli_evaluate_json_mode_outputs_canonical_result(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    _, out, _ = _run(capsys, _evaluate_argv(path, "--json"))
    body = json.loads(out)
    expected_keys = {
        "decision", "triggered_rules", "risk_scores", "blast_radius", "explanation",
        "policy_decision", "risk_threshold_triggered", "policy_version",
        "payload_scan_stop_reason", "reasons", "rich_explanation", "facts_source",
    }
    assert set(body.keys()) == expected_keys
    assert body["facts_source"] == "unverified_input"


def test_cli_evaluate_json_mode_serializes_unknown_users_as_null(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    _, out, _ = _run(capsys, _evaluate_argv(path, "--json"))
    body = json.loads(out)
    assert body["blast_radius"]["affected_users"] is None


# ---------------------------------------------------------------------------
# Policy selection
# ---------------------------------------------------------------------------


def test_cli_evaluate_custom_policy_flag_is_used(tmp_path, capsys):
    path = _write_action_json(tmp_path)
    _, out, _ = _run(capsys, _evaluate_argv(path, "--json", policy=_CLI_POLICY))
    body = json.loads(out)
    assert body["policy_version"] == "evaluate-cli-test-1"


# ---------------------------------------------------------------------------
# Verbose logging
# ---------------------------------------------------------------------------


def test_cli_evaluate_verbose_logs_policy_and_engine_failures(tmp_path, capsys, caplog):
    path = _write_action_json(tmp_path)
    marker = "secret-internal-token-xyz"

    with caplog.at_level(logging.INFO, logger="voscus.cli.evaluate"):
        missing_policy = str(tmp_path / "no-such-policy.yaml")
        code, _, _ = _run(capsys, _evaluate_argv(path, "--verbose", policy=missing_policy))
    assert code == 1
    assert any("policy_load_failed" in r.getMessage() for r in caplog.records)
    assert any("exception_type=PolicyValidationError" in r.getMessage() for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="voscus.cli.evaluate"):
        with patch("voscus.cli.evaluate_action", side_effect=DecisionEngineError(marker)):
            code, _, _ = _run(capsys, _evaluate_argv(path, "--verbose"))
    assert code == 1
    assert any("engine_failure" in r.getMessage() for r in caplog.records)
    assert any("exception_type=DecisionEngineError" in r.getMessage() for r in caplog.records)
    assert marker not in caplog.text

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="voscus.cli.evaluate"):
        with patch("voscus.cli.evaluate_action", side_effect=RuntimeError(marker)):
            code, _, _ = _run(capsys, _evaluate_argv(path, "--verbose"))
    assert code == 1
    assert any("unexpected_failure" in r.getMessage() for r in caplog.records)
    assert any("exception_type=RuntimeError" in r.getMessage() for r in caplog.records)
    assert marker not in caplog.text


def test_cli_evaluate_verbose_logs_metadata_without_payload(tmp_path, capsys, caplog):
    marker = "payload-secret-marker"
    path = _write_action_json(tmp_path, payload={"note": marker})
    with caplog.at_level(logging.INFO, logger="voscus.cli.evaluate"):
        code, _, _ = _run(capsys, _evaluate_argv(path, "--verbose"))
    assert code == 0

    records = [r for r in caplog.records if r.name == "voscus.cli.evaluate"]
    assert any("evaluation_completed" in r.getMessage() for r in records)
    assert any("decision=ALLOW" in r.getMessage() for r in records)
    assert any("policy_version=evaluate-cli-test-1" in r.getMessage() for r in records)
    assert any("facts_source=unverified_input" in r.getMessage() for r in records)
    assert marker not in caplog.text


# ---------------------------------------------------------------------------
# Sanity: reuses the canonical engine path
# ---------------------------------------------------------------------------


def test_cli_evaluate_policy_version_matches_loaded_policy_file(tmp_path, capsys):
    policy_set = load_policy_file(_CLI_POLICY)
    path = _write_action_json(tmp_path)
    _, out, _ = _run(capsys, _evaluate_argv(path))
    assert f"Policy Version: {policy_set.policy_version}" in out
