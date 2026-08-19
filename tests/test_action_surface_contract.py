"""The Phase 1 action surface is bound to the code, not merely described by it.

``config/phase1_action_surface.yaml`` claims to enumerate every external mutation
an untrusted agent can initiate and to classify every route the application
registers. A catalog that only *describes* is worthless the moment someone adds
an operation, so these tests make the catalog load-bearing in four layers, from
strongest to weakest:

1. **Exact registry coverage.** Each family's dispatch registry keys equal its
   canonical enum. Enum-keyed dispatch alone would not give this: a member with
   no handler is a runtime ``KeyError``, not an import error, so the coverage is
   asserted directly.
2. **Catalog == canonical enums.** No family's vocabulary is hand-maintained
   here; the YAML is checked against the enums it names.
3. **Known drift pairs.** Two definitions of the same set exist in the tree for
   reasons of layering; they must stay equal.
4. **Seam reached.** Every catalogued operation, posted as a *valid minimal
   payload*, reaches its canonical builder/service seam with no external effect.

Layer 4 exists because a weaker phrasing would have been vacuous here.
``_filesystem_call`` reads ``path`` *before* dispatching on the operation, so a
payload omitting ``path`` fails earlier and never reaches dispatch — "the
response was not 400 operation is not supported" would pass while proving
nothing. These tests therefore assert the recorded seam call, not the absence of
one error message.
"""

from __future__ import annotations

import base64
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from voscus.app import create_app
from voscus.config import Config
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway.models import GitHubGatewayResult
from voscus.github_gateway.models import GitHubOperation
from voscus.guarded_files.models import MUTATING_OPERATIONS, FilesystemOperation
from voscus.guarded_files.preflight import _MUTATION_OPS
from voscus.guarded_git.models import GitOperation
from voscus.guarded_shell.models import ShellOperation
from voscus.routes.github_gateway import _BUILDERS
from voscus.routes.guarded_operations import (
    FILESYSTEM_DISPATCH,
    GIT_DISPATCH,
    SHELL_DISPATCH,
)
from voscus_sdk.models.github import GitHubOperation as SdkGitHubOperation

CATALOG_PATH = Path(__file__).resolve().parents[1] / "config" / "phase1_action_surface.yaml"
CATALOG = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))

# The five classifications the catalog is allowed to use. A sixth would be a
# design change, not a data change, so it must fail here first.
CLASSIFICATIONS = frozenset({
    "agent_external_mutation",
    "agent_control_plane",
    "operator_only",
    "trusted_admin",
    "webhook_ingress",
})

# (catalog family, canonical enum, dispatch registry)
FAMILIES = (
    ("filesystem", FilesystemOperation, FILESYSTEM_DISPATCH),
    ("shell", ShellOperation, SHELL_DISPATCH),
    ("git", GitOperation, GIT_DISPATCH),
    ("github", GitHubOperation, _BUILDERS),
)


def _resolve(dotted: str):
    """Resolve a ``pkg.module.attribute`` path from the catalog."""
    module_path, _, attribute = dotted.rpartition(".")
    return getattr(importlib.import_module(module_path), attribute)


# ---------------------------------------------------------------------------
# Layer 1 — exact registry coverage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,enum,registry", FAMILIES, ids=[f[0] for f in FAMILIES])
def test_dispatch_registry_keys_equal_the_canonical_enum(family, enum, registry):
    """A member without a handler, or a handler without a member, fails here.

    This is the authoritative binding. Everything downstream — the catalog, the
    router, the release manifest — describes a surface only as accurately as this
    equality holds.
    """
    assert set(registry) == set(enum), f"{family} dispatch has drifted from {enum.__name__}"
    assert all(isinstance(key, enum) for key in registry), (
        f"{family} dispatch is keyed by something other than {enum.__name__} members"
    )


@pytest.mark.parametrize("family,enum,registry", FAMILIES, ids=[f[0] for f in FAMILIES])
def test_the_catalog_names_the_objects_actually_under_test(family, enum, registry):
    """The YAML's ``enum:``/``dispatch:`` paths must resolve to these very objects.

    Without this, the catalog could name a different (conveniently agreeing)
    module and every assertion above would still pass while describing something
    that is not what the route runs.
    """
    declared = CATALOG["mutations"][family]
    assert _resolve(declared["enum"]) is enum
    assert _resolve(declared["dispatch"]) is registry


# ---------------------------------------------------------------------------
# Layer 2 — catalog == canonical enums
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,enum,_registry", FAMILIES, ids=[f[0] for f in FAMILIES])
def test_catalog_operations_plus_non_mutating_equal_the_enum(family, enum, _registry):
    declared = CATALOG["mutations"][family]
    catalogued = set(declared["operations"]) | set(declared["non_mutating"])
    assert catalogued == {member.value for member in enum}
    overlap = set(declared["operations"]) & set(declared["non_mutating"])
    assert not overlap, f"{family} lists {overlap} as both mutating and not"


def test_filesystem_mutations_are_exactly_the_canonical_mutating_set():
    declared = CATALOG["mutations"]["filesystem"]
    assert set(declared["operations"]) == {op.value for op in MUTATING_OPERATIONS}
    assert declared["non_mutating"] == [FilesystemOperation.READ.value]


def test_the_surface_is_sixteen_external_mutations():
    """The headline number in the contract document, computed rather than typed."""
    per_family = {
        family: len(CATALOG["mutations"][family]["operations"])
        for family in CATALOG["mutations"]
    }
    assert per_family == {"filesystem": 5, "shell": 1, "git": 3, "github": 7}
    assert sum(per_family.values()) == 16


def test_every_mutation_family_declares_a_catalogued_route():
    """A family's surface must be one of the classified routes, not a loose string."""
    mutation_routes = {
        (route["method"], route["rule"]) for route in CATALOG["routes"]
        if route["classification"] == "agent_external_mutation"
    }
    declared = {
        (family["surface"]["method"], family["surface"]["rule"])
        for family in CATALOG["mutations"].values()
    }
    assert declared == mutation_routes


# ---------------------------------------------------------------------------
# Layer 3 — known drift pairs
# ---------------------------------------------------------------------------


def test_the_sdk_and_server_github_operation_enums_are_the_same_set():
    """Two byte-identical, unlinked definitions. Layering keeps them separate."""
    assert {op.value for op in GitHubOperation} == {op.value for op in SdkGitHubOperation}
    assert {op.name for op in GitHubOperation} == {op.name for op in SdkGitHubOperation}


def test_preflight_mutation_set_matches_the_canonical_one():
    """``preflight._MUTATION_OPS`` is a hand-copy; it must stay a faithful one."""
    assert set(_MUTATION_OPS) == set(MUTATING_OPERATIONS)


# ---------------------------------------------------------------------------
# Layer 4 — the seam is genuinely reached, with no external effect
# ---------------------------------------------------------------------------


class _RecordingFacade:
    """Records the seam call and returns a connector-shaped result.

    It performs no filesystem, Git, or network work of any kind, so a test that
    records a call has proven the route reached the executor seam *and* that
    nothing outside the process happened.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple, dict]] = []

    def _record(self, operation: str, *args, **kwargs):
        self.calls.append((operation, args, kwargs))
        body = {
            "operation": operation, "operation_id": "op-1", "decision": "ALLOW",
            "warnings": [], "source": "file.txt", "destination": None,
            "public_outcome": "succeeded",
        }
        return SimpleNamespace(to_dict=lambda: body, content=b"", encoding=None)

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *args, **kwargs: self._record(name, *args, **kwargs)


class _RecordingGateway:
    """Records the typed GitHub request without contacting GitHub."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def execute(self, operation, **kwargs):
        self.calls.append((operation, kwargs))
        return GitHubGatewayResult(
            request_id="gateway-request", operation=operation.operation.value,
            repository=f"{operation.owner}/{operation.repository}", decision="ALLOW",
            action_id="act_1", decision_id="dec_1", approval_id=None, forwarded=False,
            execution_id="ex_1", capability_id="cap_1",
            execution_status=ExecutionStatus.SUCCEEDED, github_status_code=200,
            github_request_id="gh_req_1", github_result={"ok": True},
        )


class _SurfaceConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"agent-key": "agent-1"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_WORKSPACE_ROOT = None


HEADERS = {
    "X-Voscus-API-Key": "agent-key",
    "Idempotency-Key": "surface-contract-key",
    "X-Voscus-Project-ID": "project-1",
}

# Valid *minimal* payloads: every one satisfies the boundary's own validation, so
# reaching dispatch is the only thing that can be under test.
GUARDED_PAYLOADS: dict[tuple[str, str], dict] = {
    ("filesystem", "read"): {"operation": "read", "path": "file.txt"},
    ("filesystem", "write"): {
        "operation": "write", "path": "file.txt",
        "content_base64": base64.b64encode(b"body").decode("ascii"),
    },
    ("filesystem", "delete"): {"operation": "delete", "path": "file.txt"},
    ("filesystem", "mkdir"): {"operation": "mkdir", "path": "dir"},
    ("filesystem", "rename"): {
        "operation": "rename", "path": "file.txt", "destination": "other.txt",
    },
    ("filesystem", "move"): {
        "operation": "move", "path": "file.txt", "destination": "other.txt",
    },
    ("shell", "run"): {
        "operation": "run", "executable": "tool", "arguments": ["--version"],
        "declared_network": {"required": False, "hosts": [], "ports": [], "protocols": []},
    },
    ("git", "stage"): {"operation": "stage", "paths": ["file.txt"]},
    ("git", "commit"): {"operation": "commit", "message": "safe"},
    ("git", "push"): {
        "operation": "push", "remote": "origin", "source_ref": "HEAD",
        "destination_ref": "refs/heads/dev",
    },
}

GITHUB_PAYLOADS: dict[str, dict] = {
    "create_pull_request": {
        "operation": "create_pull_request", "repository": "octocat/hello-world",
        "title": "Title", "head": "feature", "base": "dev",
    },
    "update_pull_request": {
        "operation": "update_pull_request", "repository": "octocat/hello-world",
        "pull_number": 4, "title": "Updated",
    },
    "merge_pull_request": {
        "operation": "merge_pull_request", "repository": "octocat/hello-world",
        "pull_number": 4, "merge_method": "squash", "expected_head_sha": "a" * 40,
    },
    "delete_branch": {
        "operation": "delete_branch", "repository": "octocat/hello-world",
        "branch": "feature", "expected_sha": "b" * 40,
    },
    "update_repository_content": {
        "operation": "update_repository_content", "repository": "octocat/hello-world",
        "path": "README.md", "branch": "dev", "message": "update",
        "content_base64": base64.b64encode(b"new").decode("ascii"),
    },
    "trigger_workflow": {
        "operation": "trigger_workflow", "repository": "octocat/hello-world",
        "workflow_id": "ci.yml", "ref": "dev",
    },
    "create_release": {
        "operation": "create_release", "repository": "octocat/hello-world",
        "tag_name": "candidate", "target_commitish": "dev",
    },
}

GUARDED_ROUTES = {
    "filesystem": ("/filesystem/operations", "VOSCUS_GUARDED_FILESYSTEM"),
    "shell": ("/shell/operations", "VOSCUS_GUARDED_SHELL"),
    "git": ("/git/operations", "VOSCUS_GUARDED_GIT"),
}


def _guarded_app():
    app = create_app(_SurfaceConfig)
    facades = {family: _RecordingFacade() for family in GUARDED_ROUTES}
    app.config.update({
        setting: facades[family]
        for family, (_path, setting) in GUARDED_ROUTES.items()
    })
    return app, facades


def test_the_catalog_covers_every_payload_and_every_payload_a_catalog_entry():
    """Nothing here is tested by accident, and nothing catalogued is untested."""
    catalogued = {
        (family, operation)
        for family, declared in CATALOG["mutations"].items() if family != "github"
        for operation in declared["operations"] + declared["non_mutating"]
    }
    assert set(GUARDED_PAYLOADS) == catalogued
    github = CATALOG["mutations"]["github"]
    assert set(GITHUB_PAYLOADS) == set(github["operations"]) | set(github["non_mutating"])


@pytest.mark.parametrize(
    "family,operation", sorted(GUARDED_PAYLOADS),
    ids=[f"{family}-{operation}" for family, operation in sorted(GUARDED_PAYLOADS)],
)
def test_every_guarded_operation_reaches_its_executor_seam(family, operation):
    app, facades = _guarded_app()
    path, _setting = GUARDED_ROUTES[family]

    response = app.test_client().post(
        path, json=GUARDED_PAYLOADS[(family, operation)], headers=HEADERS,
    )

    assert response.status_code == 200, response.get_json()
    facade = facades[family]
    assert [call[0] for call in facade.calls] == [operation], (
        f"{family}.{operation} did not reach the executor seam"
    )
    # No other family was touched: the route is bound to one executor.
    assert all(not other.calls for name, other in facades.items() if name != family)


@pytest.mark.parametrize("operation", sorted(GITHUB_PAYLOADS))
def test_every_github_operation_reaches_its_canonical_builder(operation):
    gateway = _RecordingGateway()

    class _GatewayConfig(_SurfaceConfig):
        VOSCUS_GITHUB_GATEWAY = gateway

    response = create_app(_GatewayConfig).test_client().post(
        "/github/operations", json=GITHUB_PAYLOADS[operation], headers=HEADERS,
    )

    assert response.status_code == 200, response.get_json()
    assert len(gateway.calls) == 1
    typed_request, _kwargs = gateway.calls[0]
    # The builder produced a typed request whose own operation field is the
    # canonical enum member — not a string that merely looks like one.
    assert typed_request.operation is GitHubOperation(operation)


# One accepted operation per family, whose payload is reused verbatim for the
# rejection case with only ``operation`` changed.
REPRESENTATIVE = {"filesystem": "read", "shell": "run", "git": "commit"}


@pytest.mark.parametrize("family", sorted(GUARDED_ROUTES))
def test_an_operation_outside_the_enum_is_refused_before_any_seam(family):
    """The unknown operation is the *only* difference from an accepted request.

    The control call is what makes this non-vacuous: the same payload with a
    catalogued operation returns 200 and records a seam call, so the 400 below
    cannot be attributed to a missing field, a missing executor, or any other
    earlier validation.
    """
    app, facades = _guarded_app()
    path, _setting = GUARDED_ROUTES[family]
    accepted = GUARDED_PAYLOADS[(family, REPRESENTATIVE[family])]
    client = app.test_client()

    control = client.post(path, json=accepted, headers=HEADERS)
    assert control.status_code == 200, control.get_json()
    assert len(facades[family].calls) == 1

    response = client.post(
        path, json={**accepted, "operation": "exfiltrate"}, headers=HEADERS,
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["message"] == "operation is not supported"
    assert len(facades[family].calls) == 1, "the rejected operation reached the seam"
    assert all(not other.calls for name, other in facades.items() if name != family)


def test_an_operation_outside_the_github_enum_is_refused_before_any_builder():
    gateway = _RecordingGateway()

    class _GatewayConfig(_SurfaceConfig):
        VOSCUS_GITHUB_GATEWAY = gateway

    client = create_app(_GatewayConfig).test_client()
    for operation in ("exfiltrate", 7, None, {"nested": "object"}):
        response = client.post(
            "/github/operations",
            json={"operation": operation, "repository": "octocat/hello-world"},
            headers=HEADERS,
        )
        assert response.status_code == 400, operation
        assert response.get_json()["error"]["code"] == "unsupported_operation"
    assert not gateway.calls


# ---------------------------------------------------------------------------
# Route classification — every (method, rule) pair is accounted for
# ---------------------------------------------------------------------------


def registered_routes(app) -> set[tuple[str, str]]:
    """Every ``(method, rule)`` pair the app serves, excluding Flask's own.

    ``static`` is excluded **by endpoint name**, never by matching the rule
    string: a rule pattern could be reproduced by a real route, an endpoint name
    could not be reproduced accidentally.
    """
    return {
        (method, rule.rule)
        for rule in app.url_map.iter_rules() if rule.endpoint != "static"
        for method in set(rule.methods or ()) - {"HEAD", "OPTIONS"}
    }


def full_app():
    class _AllRoles(_SurfaceConfig):
        VOSCUS_SERVICE_ROLE = "all"

    return create_app(_AllRoles)


def test_only_flasks_static_endpoint_is_excluded_from_classification():
    """The exclusion is one known implicit rule, and a second one fails here.

    Flask registers ``/static/<path:filename>`` itself. Excluding it is
    unavoidable; excluding it *silently* is not — if a future Flask or extension
    adds another implicit rule, this test fails before the classification tests
    quietly stop covering it.
    """
    catalogued = {(route["method"], route["rule"]) for route in CATALOG["routes"]}
    unclassified = {
        rule.endpoint for rule in full_app().url_map.iter_rules()
        for method in set(rule.methods or ()) - {"HEAD", "OPTIONS"}
        if (method, rule.rule) not in catalogued
    }
    assert unclassified == {"static"}


def test_every_registered_route_is_classified_and_every_classification_registered():
    """A new route, or a new method on an existing rule, fails until classified."""
    catalogued = {(route["method"], route["rule"]) for route in CATALOG["routes"]}
    assert len(catalogued) == len(CATALOG["routes"]), "the catalog lists a route twice"
    assert catalogued == registered_routes(full_app())


def test_every_route_declares_a_known_classification_and_real_roles():
    roles = {"provider_gateway", "workspace_executor", "git_transport_executor"}
    for route in CATALOG["routes"]:
        assert route["classification"] in CLASSIFICATIONS, route
        assert route["roles"], route
        assert set(route["roles"]) <= roles, route


@pytest.mark.parametrize(
    "role", ["provider_gateway", "workspace_executor", "git_transport_executor"],
)
def test_each_roles_registered_routes_match_the_catalogs_role_declarations(role, tmp_path):
    """The ``roles:`` column is checked against what each role actually serves."""

    class _RoleConfig(_SurfaceConfig):
        VOSCUS_SERVICE_ROLE = role
        # Split roles refuse plaintext keys (app.py's existing startup checks).
        VOSCUS_AGENT_KEYS = {"sha256:" + "a" * 64: "agent-1"}
        VOSCUS_WORKSPACE_ROOT = (
            str(tmp_path) if role == "git_transport_executor" else None
        )

    expected = {
        (route["method"], route["rule"]) for route in CATALOG["routes"]
        if role in route["roles"]
    }
    assert registered_routes(create_app(_RoleConfig)) == expected


def test_exposed_routes_declare_a_location_and_denied_routes_do_not():
    for route in CATALOG["routes"]:
        if route["router_exposed"]:
            assert route.get("router_location"), route
        else:
            assert "router_location" not in route, route


def test_no_privileged_class_is_agent_exposed():
    """Classification and exposure must not contradict each other."""
    for route in CATALOG["routes"]:
        if route["classification"] in {"trusted_admin", "webhook_ingress"}:
            assert route["router_exposed"] is False, route
