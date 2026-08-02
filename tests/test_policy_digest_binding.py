"""The capability policy digest binds complete policy semantics."""

from voscus.engine.policy_engine import load_policy_yaml
from voscus.github_gateway.policy import policy_digest as github_digest
from voscus.guarded_files.policy import policy_digest as files_digest
from voscus.guarded_git.policy import policy_digest as git_digest
from voscus.guarded_shell.policy import policy_digest as shell_digest


def _policy(*, level="warn", condition='action_type: "file_read"', reason="review"):
    return load_policy_yaml(
        f"""
schema_version: "0.2.0"
policy_version: "unchanged-version"
name: same-name
source: test
hard_blocks: {"[]" if level != "hard_blocks" else ""}
require_approval: {"[]" if level != "require_approval" else ""}
warn: {"[]" if level != "warn" else ""}
{level}:
  - id: same-rule-id
    conditions:
      {condition}
    reason: {reason}
"""
    )


def test_all_connectors_use_one_canonical_digest():
    policy = _policy()
    assert len({files_digest(policy), shell_digest(policy), git_digest(policy),
                github_digest(policy)}) == 1


def test_digest_changes_when_condition_changes_without_version_or_id_change():
    assert files_digest(_policy()) != files_digest(
        _policy(condition='action_type: "file_write"')
    )


def test_digest_changes_when_effect_changes_without_version_or_id_change():
    assert files_digest(_policy(level="warn")) != files_digest(
        _policy(level="require_approval")
    )


def test_digest_changes_when_authorization_reason_changes():
    assert files_digest(_policy(reason="first")) != files_digest(
        _policy(reason="second")
    )
