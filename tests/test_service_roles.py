"""Composition-role isolation for workspace and credentialed provider services.

Each role's route set is pinned **exactly**, as an independently hand-written
frozenset of ``(method, rule)`` pairs. Two properties of that phrasing are
load-bearing:

*Exact*, because an inclusion/exclusion spot check cannot see a route it was
never told to look for — the whole failure mode here is a route nobody thought
about being registered on a role that should not serve it.

*Hand-written*, because a set generated from the running ``url_map`` would be
self-approving: register a new route on the provider gateway and the expectation
would regenerate around it and pass. Adding a route must cost a human edit here.
The sets are also stated separately from ``config/phase1_action_surface.yaml``
for the same reason — the catalog is checked against ``url_map`` elsewhere, so a
frozenset derived from the catalog would be a third copy of one source, not an
independent statement.

Identity is the ``(method, rule)`` pair: ``/sessions/<session_id>``,
``/runs/<run_id>`` and ``/executions/<execution_id>`` each carry both a read and
a control-plane mutation, and a rule-keyed set would collapse them into one.
"""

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


# Health is registered unconditionally, so every role serves these three.
HEALTH_ROUTES: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/"),
    ("GET", "/health"),
    ("GET", "/health/live"),
})

WORKSPACE_EXECUTOR_ROUTES: frozenset[tuple[str, str]] = HEALTH_ROUTES | frozenset({
    ("POST", "/filesystem/operations"),
    ("POST", "/shell/operations"),
    ("POST", "/evaluate"),
    ("POST", "/decisions"),
    ("POST", "/admin/reload-policy"),
    ("POST", "/actions/<action_id>/executions"),
    ("GET", "/executions/<execution_id>"),
    ("PATCH", "/executions/<execution_id>"),
    ("POST", "/executions/<execution_id>/lease"),
    ("POST", "/executions/<execution_id>/lease/heartbeat"),
    ("POST", "/executions/<execution_id>/retry"),
    ("POST", "/sessions"),
    ("GET", "/sessions/<session_id>"),
    ("PATCH", "/sessions/<session_id>"),
    # The explicit terminal transitions: same credential and scope as the PATCH
    # above, which they replay against.
    ("POST", "/sessions/<session_id>/complete"),
    ("POST", "/sessions/<session_id>/cancel"),
    ("POST", "/sessions/<session_id>/runs"),
    ("GET", "/runs/<run_id>"),
    ("PATCH", "/runs/<run_id>"),
    # Chunk C agent-scoped list reads. Same credential and the same
    # agent+Project scope as the lifecycle writes above.
    ("GET", "/sessions"),
    ("GET", "/sessions/<session_id>/runs"),
    ("GET", "/runs"),
    ("GET", "/actions"),
})

PROVIDER_GATEWAY_ROUTES: frozenset[tuple[str, str]] = HEALTH_ROUTES | frozenset({
    ("POST", "/github/operations"),
    ("POST", "/webhooks/github"),
    ("GET", "/approvals"),
    ("GET", "/approvals/<approval_id>"),
    ("POST", "/approvals/<approval_id>/approve"),
    ("POST", "/approvals/<approval_id>/reject"),
    ("POST", "/approvals/<approval_id>/cancel"),
    ("POST", "/projects"),
    ("GET", "/projects"),
    ("GET", "/projects/<project_id>"),
    ("GET", "/projects/<project_id>/sessions"),
    # Chunk C operator list/detail reads. Project-scoped; the read class takes
    # no agent identifier, so none of these can be widened into an agent query.
    ("GET", "/projects/<project_id>/runs"),
    ("GET", "/projects/<project_id>/actions"),
    ("GET", "/projects/<project_id>/sessions/<session_id>"),
    ("GET", "/projects/<project_id>/runs/<run_id>"),
    # Descriptive metadata only; lifecycle state moves through the archive
    # route, which is one auditable operation rather than a settable field.
    ("PATCH", "/projects/<project_id>"),
    ("POST", "/projects/<project_id>/archive"),
    ("GET", "/recovery/operations"),
    ("GET", "/recovery/operations/<reference>"),
    ("GET", "/recovery/operations/<reference>/evidence"),
    ("POST", "/recovery/operations/<reference>/reconcile"),
    ("POST", "/recovery/operations/<reference>/resolve"),
})

GIT_TRANSPORT_ROUTES: frozenset[tuple[str, str]] = HEALTH_ROUTES | frozenset({
    ("POST", "/git/operations"),
})


def _routes(app) -> set[tuple[str, str]]:
    """Every ``(method, rule)`` the app serves, excluding Flask's own ``static``.

    Excluded by **endpoint name**: a rule pattern could be reproduced by a real
    route, an endpoint name could not be reproduced by accident. A second
    implicit rule appearing would fail the exact comparisons below rather than
    being quietly tolerated.
    """
    return {
        (method, rule.rule)
        for rule in app.url_map.iter_rules() if rule.endpoint != "static"
        for method in set(rule.methods or ()) - {"HEAD", "OPTIONS"}
    }


def test_workspace_role_serves_exactly_its_declared_routes():
    app = create_app(WorkspaceRoleConfig)
    assert _routes(app) == WORKSPACE_EXECUTOR_ROUTES
    assert app.config.get("VOSCUS_GITHUB_GATEWAY") is None


def test_provider_role_serves_exactly_its_declared_routes():
    app = create_app(ProviderRoleConfig)
    assert _routes(app) == PROVIDER_GATEWAY_ROUTES
    assert app.config.get("VOSCUS_GITHUB_GATEWAY") is not None


def test_no_role_serves_a_route_belonging_to_another_executor():
    """The three sets partition the mutation surface; only health is shared.

    Stated as its own property so that a *simultaneous* edit to two frozensets —
    the one way the exact comparisons above could both be satisfied by a widened
    role — still fails.
    """
    exclusive = (
        WORKSPACE_EXECUTOR_ROUTES - HEALTH_ROUTES,
        PROVIDER_GATEWAY_ROUTES - HEALTH_ROUTES,
        GIT_TRANSPORT_ROUTES - HEALTH_ROUTES,
    )
    for index, first in enumerate(exclusive):
        for second in exclusive[index + 1:]:
            assert not first & second

    mutation_surfaces = {
        ("POST", "/filesystem/operations"): WORKSPACE_EXECUTOR_ROUTES,
        ("POST", "/shell/operations"): WORKSPACE_EXECUTOR_ROUTES,
        ("POST", "/git/operations"): GIT_TRANSPORT_ROUTES,
        ("POST", "/github/operations"): PROVIDER_GATEWAY_ROUTES,
    }
    for surface, owner in mutation_surfaces.items():
        holders = [
            role for role in (WORKSPACE_EXECUTOR_ROUTES, PROVIDER_GATEWAY_ROUTES,
                              GIT_TRANSPORT_ROUTES) if surface in role
        ]
        assert holders == [owner], f"{surface} is served by more than its own role"


def test_workspace_role_rejects_provider_credentials():
    class InvalidWorkspaceConfig(WorkspaceRoleConfig):
        VOSCUS_GITHUB_TOKEN = "must-not-be-present"

    with pytest.raises(RuntimeError, match="must not receive GitHub API credentials"):
        create_app(InvalidWorkspaceConfig)


def test_git_transport_role_serves_exactly_its_declared_routes(tmp_path):
    class GitTransportConfig(_BaseConfig):
        VOSCUS_SERVICE_ROLE = "git_transport_executor"
        VOSCUS_WORKSPACE_ROOT = str(tmp_path)
        VOSCUS_GITHUB_TOKEN = None

    app = create_app(GitTransportConfig)
    assert _routes(app) == GIT_TRANSPORT_ROUTES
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
