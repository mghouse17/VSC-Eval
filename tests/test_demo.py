"""`voscus demo`: the end-to-end story runs for real and checks itself.

Guarantees under test (docs/cli.md, `demo`):
- every outcome follows the decision: the credential commit is BLOCKed and never
  happens, escalations pause until a human decides through the real approvals
  CLI, and the result matches whatever the human chose;
- the planted credential is never printed and never reaches the audit trail;
- the demo exits non-zero when anything does not behave as decided;
- the Git policy it uses is a byte-identical copy of policies/git.yaml.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from voscus import cli, demo

_REPO_ROOT = Path(__file__).resolve().parents[1]
_NEEDS_GIT = pytest.mark.skipif(shutil.which("git") is None, reason="the demo needs Git")


def test_bundled_git_policy_is_byte_identical_to_repository_policy():
    assert (demo._GIT_POLICY.read_bytes()  # pylint: disable=protected-access  # pinned copy
            == (_REPO_ROOT / "policies" / "git.yaml").read_bytes())


@_NEEDS_GIT
def test_auto_demo_tells_the_whole_story_and_passes_its_self_check(capsys):
    code = cli.main(["demo", "--auto"])
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK, out
    for expected in (
        "Voscus decided: ALLOW",
        "Voscus decided: BLOCK",
        "git-block-secret-in-diff",
        "git-approval-history-rewrite",
        "git-approval-protected-branch",
        "rejected. The force push never ran",
        "approved and pushed",
        "hash chain valid",
        "the leaked key appears in none of them",
        "Every action ran only as Voscus and the human decided.",
    ):
        assert expected in out, expected
    assert out.count("Voscus decided: ESCALATE") == 2
    assert demo._FAKE_AWS_KEY not in out  # pylint: disable=protected-access  # never printed


@_NEEDS_GIT
def test_interactive_outcomes_follow_the_human_whatever_they_choose(capsys):
    # The opposite of the recommended choices: approve the force push, reject
    # the clean push. The demo must still pass, because what ran is exactly
    # what the human decided.
    answers = iter(["y", "n"])
    code = demo.run_demo(auto=False, input_fn=lambda _prompt: next(answers),
                         operator_cli=cli.main)
    out = capsys.readouterr().out

    assert code == 0, out
    assert "approved, so the force push ran" in out
    assert "rejected. Nothing was pushed." in out
    assert "approved by you" in out and "rejected by you" in out


@_NEEDS_GIT
def test_demo_fails_when_an_outcome_does_not_match(capsys, monkeypatch):
    class _Broken:  # pylint: disable=too-few-public-methods  # stand-in result
        valid = False
        checked_count = 0

    monkeypatch.setattr(demo, "verify_audit_chain", lambda _conn: _Broken())
    code = demo.run_demo(auto=True, operator_cli=cli.main)
    out = capsys.readouterr().out

    assert code == 1
    assert "Something did not behave as decided" in out
    assert "the audit chain did not verify" in out


def test_missing_git_is_a_clean_error(capsys, monkeypatch):
    monkeypatch.setattr(demo.shutil, "which", lambda _name: None)
    code = cli.main(["demo", "--auto"])
    captured = capsys.readouterr()

    assert code == cli.EXIT_ENGINE_ERROR
    assert "the demo needs Git on your PATH" in captured.err
    assert captured.out == ""
