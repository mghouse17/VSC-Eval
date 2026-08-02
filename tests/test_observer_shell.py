"""Golden test: force-push / history-rewrite observed from a parsed shell command."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.guarded_shell import normalizer, preflight
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import GitShellMutationDeniedError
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


@pytest.mark.parametrize(
    "arguments",
    [
        ("branch", "topic"),
        ("checkout", "topic"),
        ("reset", "--hard", "HEAD~2"),
        ("rebase", "main"),
        ("merge", "topic"),
        ("tag", "v1"),
        ("add", "file.txt"),
        ("restore", "--staged", "file.txt"),
        ("commit", "-m", "message"),
        ("push", "--force", "origin", "main"),
    ],
)
def test_shell_git_mutations_are_structurally_denied(
    tmp_path: Path, arguments: tuple[str, ...]
):
    with pytest.raises(GitShellMutationDeniedError) as caught:
        _decide(tmp_path, arguments)
    assert caught.value.code == "git_shell_mutation_denied"


@pytest.mark.parametrize(
    "arguments",
    [
        ("-c", "alias.status=!malicious", "status"),
        ("--exec-path=/tmp/helpers", "status"),
        ("unknown-alias",),
        ("diff", "--ext-diff"),
        ("cat-file", "--filters", "HEAD:file"),
    ],
)
def test_shell_git_indirect_effects_fail_closed(
    tmp_path: Path, arguments: tuple[str, ...]
):
    with pytest.raises(GitShellMutationDeniedError):
        _decide(tmp_path, arguments)


def test_shell_git_inspection_is_also_structurally_denied(tmp_path: Path):
    with pytest.raises(GitShellMutationDeniedError):
        _decide(tmp_path, ("status",))


def test_renamed_git_binary_is_denied_by_content_identity(tmp_path: Path):
    installed_git = shutil.which("git")
    if installed_git is None:
        pytest.skip("git is unavailable")
    renamed = tmp_path.parent / ("inspection-tool.exe" if os.name == "nt" else "inspection-tool")
    shutil.copy(installed_git, renamed)
    if os.name != "nt":
        os.chmod(renamed, 0o755)
    resolved = os.path.realpath(renamed)
    config = GuardedShellConfig.for_workspace(
        str(tmp_path), allowed_executables={os.path.normcase(resolved): None}
    )
    request = ShellActionRequest(executable=resolved, arguments=("status",))

    with pytest.raises(GitShellMutationDeniedError):
        preflight.assess(request, ACTOR, config, git_inspector=make_inspector())
