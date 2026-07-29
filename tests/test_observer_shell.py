"""Golden test: force-push / history-rewrite observed from a parsed shell command."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.guarded_shell import normalizer, preflight
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.models import ShellActionRequest
from tests.guarded_shell_support import ACTOR, make_inspector, make_trusted_copy

_SHELL_POLICY = load_policy_file("policies/shell.yaml")


def _decide(tmp_path: Path, arguments: tuple[str, ...]):
    git_exe = make_trusted_copy("git", tmp_path.parent)
    config = GuardedShellConfig.for_workspace(
        str(tmp_path), allowed_executables={os.path.normcase(git_exe): None}
    )
    request = ShellActionRequest(executable=git_exe, arguments=arguments)
    assessment = preflight.assess(request, ACTOR, config, git_inspector=make_inspector())
    action, observation = normalizer.build_action_and_observation(assessment)
    evaluation = evaluate_action(action=action, policy_set=_SHELL_POLICY,
                                 observation=observation, facts_source=CONNECTOR_OBSERVED)
    return action, evaluation.decision_result.decision.value


def test_shell_force_push_escalates(tmp_path: Path):
    action, decision = _decide(tmp_path, ("push", "--force", "origin", "main"))
    assert action.payload["observed"]["force_push"] is True
    assert action.payload["observed"]["history_rewrite"] is True
    assert decision == "ESCALATE"


def test_shell_reset_hard_escalates(tmp_path: Path):
    action, decision = _decide(tmp_path, ("reset", "--hard", "HEAD~2"))
    assert action.payload["observed"]["history_rewrite"] is True
    assert decision == "ESCALATE"


def test_shell_ordinary_git_does_not_escalate_on_force(tmp_path: Path):
    action, _decision = _decide(tmp_path, ("status",))
    assert action.payload["observed"]["force_push"] is False
    assert action.payload["observed"]["history_rewrite"] is False
