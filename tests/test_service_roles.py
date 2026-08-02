"""Composition-role isolation for workspace and credentialed provider services."""

from __future__ import annotations

import hashlib

import pytest

from voscus.app import create_app
from voscus.config import Config
from voscus.guarded_git.service import GuardedGit


class _BaseConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/default.yaml"
    VOSCUS_WORKERS = 1
    VOSCUS_ADMIN_KEY = None
    VOSCUS_AGENT_KEYS = {
        "sha256:" + hashlib.sha256(b"agent-key").hexdigest(): "agent-1"
    }
    VOSCUS_OPERATOR_KEYS = {
        "sha256:" + hashlib.sha256(b"operator-key").hexdigest(): "operator-1"
    }
    VOSCUS_GITHUB_WEBHOOK_SECRET = None


class WorkspaceRoleConfig(_BaseConfig):
    VOSCUS_SERVICE_ROLE = "workspace_executor"
    VOSCUS_WORKSPACE_ROOT = None
    VOSCUS_GITHUB_TOKEN = None
    VOSCUS_GITHUB_ALLOWED_REPOSITORIES = ""


class ProviderRoleConfig(_BaseConfig):
    VOSCUS_SERVICE_ROLE = "provider_gateway"
    VOSCUS_WORKSPACE_ROOT = None
    VOSCUS_GITHUB_TOKEN = "provider-secret"
    VOSCUS_GITHUB_ALLOWED_REPOSITORIES = "owner/repository"


def _rules(app) -> set[str]:
    return {rule.rule for rule in app.url_map.iter_rules()}


def test_workspace_role_exposes_no_provider_or_recovery_routes():
    app = create_app(WorkspaceRoleConfig)
    rules = _rules(app)
    assert "/filesystem/operations" in rules
    assert "/shell/operations" in rules
    assert "/git/operations" not in rules
    assert "/admin/reload-policy" in rules
    assert "/github/operations" not in rules
    assert "/recovery/operations" not in rules
    assert "/approvals" not in rules
    assert app.config.get("VOSCUS_GITHUB_GATEWAY") is None


def test_provider_role_exposes_only_provider_recovery_and_health_surfaces():
    app = create_app(ProviderRoleConfig)
    rules = _rules(app)
    assert "/health" in rules
    assert "/github/operations" in rules
    assert "/recovery/operations" in rules
    assert "/approvals" in rules
    assert "/filesystem/operations" not in rules
    assert "/shell/operations" not in rules
    assert "/git/operations" not in rules
    assert "/decisions" not in rules
    assert "/admin/reload-policy" not in rules
    assert app.config.get("VOSCUS_GITHUB_GATEWAY") is not None


def test_workspace_role_rejects_provider_credentials():
    class InvalidWorkspaceConfig(WorkspaceRoleConfig):
        VOSCUS_GITHUB_TOKEN = "must-not-be-present"

    with pytest.raises(RuntimeError, match="must not receive GitHub API credentials"):
        create_app(InvalidWorkspaceConfig)


def test_git_transport_role_exposes_only_git_and_health(tmp_path):
    class GitTransportConfig(_BaseConfig):
        VOSCUS_SERVICE_ROLE = "git_transport_executor"
        VOSCUS_WORKSPACE_ROOT = str(tmp_path)
        VOSCUS_GITHUB_TOKEN = None

    app = create_app(GitTransportConfig)
    rules = _rules(app)
    assert "/health" in rules
    assert "/git/operations" in rules
    assert "/filesystem/operations" not in rules
    assert "/shell/operations" not in rules
    assert "/github/operations" not in rules
    assert "/approvals" not in rules
    assert isinstance(app.config.get("VOSCUS_GUARDED_GIT"), GuardedGit)


def test_git_transport_role_requires_workspace():
    class InvalidGitTransportConfig(_BaseConfig):
        VOSCUS_SERVICE_ROLE = "git_transport_executor"
        VOSCUS_WORKSPACE_ROOT = None
        VOSCUS_GITHUB_TOKEN = None

    with pytest.raises(RuntimeError, match="requires a workspace"):
        create_app(InvalidGitTransportConfig)


def test_provider_role_rejects_workspace_authority(tmp_path):
    class InvalidProviderConfig(ProviderRoleConfig):
        VOSCUS_WORKSPACE_ROOT = str(tmp_path)

    with pytest.raises(RuntimeError, match="must not receive a workspace"):
        create_app(InvalidProviderConfig)


def test_unknown_service_role_fails_closed():
    class InvalidRoleConfig(_BaseConfig):
        VOSCUS_SERVICE_ROLE = "everything"

    with pytest.raises(RuntimeError, match="SERVICE_ROLE"):
        create_app(InvalidRoleConfig)


@pytest.mark.parametrize("setting", ["VOSCUS_AGENT_KEYS", "VOSCUS_OPERATOR_KEYS"])
def test_split_roles_reject_reusable_authentication_keys(setting):
    class InvalidWorkspaceConfig(WorkspaceRoleConfig):
        pass

    setattr(InvalidWorkspaceConfig, setting, {"reusable-secret": "identity"})
    with pytest.raises(RuntimeError, match="require SHA-256 verifiers"):
        create_app(InvalidWorkspaceConfig)


def test_split_roles_reject_legacy_reusable_admin_key():
    class InvalidWorkspaceConfig(WorkspaceRoleConfig):
        VOSCUS_ADMIN_KEY = "reusable-secret"

    with pytest.raises(RuntimeError, match="reusable admin key"):
        create_app(InvalidWorkspaceConfig)
