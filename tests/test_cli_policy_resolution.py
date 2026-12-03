"""Default-policy resolution for `voscus evaluate`.

Guarantee under test: the bundled default policy is used ONLY when the caller
chose no policy at all (no --policy, VOSCUS_POLICY_PATH unset) and
./policies/default.yaml does not exist. Any explicit choice that is missing,
empty or invalid still fails closed — it is never silently replaced.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.factories import make_action_dict
from voscus import cli

_REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(name="action_path")
def _action_path(tmp_path):
    path = tmp_path / "action.json"
    path.write_text(json.dumps(make_action_dict(agent_id="test-agent")), encoding="utf-8")
    return path


@pytest.fixture(name="empty_cwd")
def _empty_cwd(tmp_path, monkeypatch):
    """A working directory with no policies/ folder and no policy env var."""
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.delenv("VOSCUS_POLICY_PATH", raising=False)
    return cwd


def _run(capsys, argv):
    exit_code = cli.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def test_bundled_policy_is_byte_identical_to_repository_default():
    bundled = cli._BUNDLED_DEFAULT_POLICY_PATH  # pylint: disable=protected-access
    assert bundled.read_bytes() == (_REPO_ROOT / "policies" / "default.yaml").read_bytes()


def test_no_policy_outside_repo_falls_back_to_bundled(empty_cwd, action_path, capsys):
    del empty_cwd
    code, out, err = _run(capsys, ["evaluate", "--action-json", str(action_path)])
    assert code == cli.EXIT_OK, err
    assert "Decision:" in out


def test_resolution_prefers_local_default_when_present(empty_cwd):
    (empty_cwd / "policies").mkdir()
    (empty_cwd / "policies" / "default.yaml").write_text("x", encoding="utf-8")
    assert cli._resolve_policy_path(None) == "policies/default.yaml"  # pylint: disable=protected-access


def test_invalid_local_default_fails_closed_not_bundled(empty_cwd, action_path, capsys):
    (empty_cwd / "policies").mkdir()
    (empty_cwd / "policies" / "default.yaml").write_text("not: [valid", encoding="utf-8")
    code, _, err = _run(capsys, ["evaluate", "--action-json", str(action_path)])
    assert code == cli.EXIT_ENGINE_ERROR
    assert "policy could not be loaded" in err


def test_missing_explicit_policy_fails_closed(empty_cwd, action_path, capsys):
    missing = empty_cwd / "nope.yaml"
    code, _, err = _run(
        capsys, ["evaluate", "--action-json", str(action_path), "--policy", str(missing)]
    )
    assert code == cli.EXIT_ENGINE_ERROR
    assert "policy could not be loaded" in err


def test_missing_env_policy_fails_closed(empty_cwd, action_path, capsys, monkeypatch):
    monkeypatch.setenv("VOSCUS_POLICY_PATH", str(empty_cwd / "nope.yaml"))
    code, _, err = _run(capsys, ["evaluate", "--action-json", str(action_path)])
    assert code == cli.EXIT_ENGINE_ERROR
    assert "policy could not be loaded" in err


def test_empty_env_policy_is_not_treated_as_unset(empty_cwd, monkeypatch):
    del empty_cwd
    monkeypatch.setenv("VOSCUS_POLICY_PATH", "")
    assert cli._resolve_policy_path(None) == ""  # pylint: disable=protected-access


def test_verbose_reports_bundled_policy_source(empty_cwd, action_path, capsys, caplog):
    del empty_cwd
    with caplog.at_level("INFO", logger="voscus.cli.evaluate"):
        code, _, err = _run(capsys, ["evaluate", "--action-json", str(action_path), "-v"])
    assert code == cli.EXIT_OK, err
    assert "policy_source=bundled" in caplog.text
