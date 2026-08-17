"""Offline safety tests for the pre-created-PR real security demo."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "github_pr_security_real_demo.py"
_SPEC = importlib.util.spec_from_file_location("github_pr_security_real_demo", _SCRIPT)
assert _SPEC and _SPEC.loader
demo = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = demo
_SPEC.loader.exec_module(demo)


def environment(**overrides: str) -> dict[str, str]:
    values = {
        "VOSCUS_SECURITY_DEMO_GITHUB_OWNER": "octocat",
        "VOSCUS_SECURITY_DEMO_GITHUB_REPOSITORY": demo.DEFAULT_REPOSITORY,
        "VOSCUS_SECURITY_DEMO_GITHUB_PULL_NUMBER": "7",
        "VOSCUS_GITHUB_TOKEN": "test-token",
        "VOSCUS_GITHUB_ALLOWED_REPOSITORIES": f"octocat/{demo.DEFAULT_REPOSITORY}",
        "VOSCUS_GITHUB_PROTECTED_BRANCHES": "main",
    }
    values.update(overrides)
    return values


def test_environment_requires_fixed_disposable_identity_and_pull():
    config = demo.SecurityDemoConfig.from_environment(environment())
    assert config.pull_number == 7 and config.repository == demo.DEFAULT_REPOSITORY
    for updates in (
        {"VOSCUS_SECURITY_DEMO_GITHUB_REPOSITORY": "production"},
        {"VOSCUS_SECURITY_DEMO_GITHUB_PULL_NUMBER": "0"},
        {"VOSCUS_GITHUB_ALLOWED_REPOSITORIES": "octocat/other"},
        {"VOSCUS_GITHUB_PROTECTED_BRANCHES": "develop"},
    ):
        with pytest.raises(demo.DemoSafetyError):
            demo.SecurityDemoConfig.from_environment(environment(**updates))


def test_exact_confirmation_names_repository_and_pull():
    config = demo.SecurityDemoConfig.from_environment(environment())
    phrase = f"INSPECT AND BLOCK {config.full_name}#{config.pull_number}"
    demo._confirm(config, lambda _prompt: phrase)  # pylint: disable=protected-access
    with pytest.raises(demo.DemoSafetyError):
        demo._confirm(config, lambda _prompt: "yes")  # pylint: disable=protected-access


class _Gh:
    def __init__(self, config, *, path=demo.DEMO_PATH):
        self.config = config
        self.path = path

    def json(self, endpoint):
        suffix = endpoint.removeprefix(f"repos/{self.config.full_name}")
        if not suffix:
            return {
                "name": demo.DEFAULT_REPOSITORY,
                "private": False,
                "visibility": "public",
                "description": demo.DESCRIPTION,
                "default_branch": "main",
            }
        if suffix == "/topics":
            return {"names": [demo.TOPIC]}
        if suffix == f"/pulls/{self.config.pull_number}":
            return {
                "state": "open", "merged": False,
                "head": {"sha": "a" * 40, "repo": {"full_name": self.config.full_name}},
                "base": {"ref": "main"},
            }
        if suffix.startswith(f"/pulls/{self.config.pull_number}/files"):
            return [{"filename": self.path, "status": "added"}]
        raise AssertionError(endpoint)


def test_remote_guard_requires_exact_metadata_and_demo_path():
    config = demo.SecurityDemoConfig.from_environment(environment())
    pr = demo._inspect_disposable_pr(_Gh(config), config)  # pylint: disable=protected-access
    assert pr["state"] == "open"
    with pytest.raises(demo.DemoSafetyError):
        demo._inspect_disposable_pr(  # pylint: disable=protected-access
            _Gh(config, path="src/production.py"), config
        )
