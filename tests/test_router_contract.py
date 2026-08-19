"""The router is default-deny, and its allowlist is the catalog's allowlist.

``containment/nginx.conf`` is the only thing standing between the sandboxed agent
and every route its backends register. Before PR4 it ended in a catch-all
``location /`` that proxied everything, so a route became agent-reachable the
moment it was added — which is how ``/admin/reload-policy`` came to be exposed.
It now ends in ``location / { return 404; }``.

Two sides describe that boundary and they are **different types**: nginx matches
on *paths*; ``config/phase1_action_surface.yaml`` is keyed on *(method, rule)*
pairs whose Flask converters (``/executions/<execution_id>``) have no mechanical
nginx translation. A direct set comparison is therefore impossible, and the
checks here are a projection plus guards:

* each exposed catalog entry declares its ``router_location`` verbatim, and the
  projected set of those strings is compared **both directions** against the
  locations parsed from the config;
* a **method-consistency guard**, because nginx is path-scoped: exposing a path
  exposes every method on it, so a catalog claiming ``GET /x`` exposed and
  ``POST /x`` denied would describe a boundary nginx does not implement;
* a **shadowing guard** that runs nginx's own location-matching algorithm over a
  concrete path for every catalogued route, so a denied route cannot be
  reachable via some *other* location's prefix.

The last one is what makes this more than a string comparison: ``^~ /health/``
would never appear in the exposed-location set for ``/health/live``, yet it would
expose it.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
import yaml

from voscus.app import create_app
from voscus.config import Config

_ROOT = Path(__file__).resolve().parents[1]
ROUTER_CONFIG = (_ROOT / "containment" / "nginx.conf").read_text(encoding="utf-8")
CATALOG = yaml.safe_load(
    (_ROOT / "config" / "phase1_action_surface.yaml").read_text(encoding="utf-8")
)

# Which Compose service each role runs as. `/health` is registered on all three
# roles and the router sends it to `voscus`, so a route is correctly routed when
# its backend serves *any* of its roles.
BACKEND_FOR_ROLE = {
    "workspace_executor": "voscus",
    "provider_gateway": "voscus-provider-gateway",
    "git_transport_executor": "voscus-git-transport",
}

_LOCATION = re.compile(r"^\s*location\s+(?P<spec>[^{]+?)\s*\{", re.MULTILINE)
_PROXY_PASS = re.compile(r"proxy_pass\s+http://(?P<backend>[^:;/]+)")


class _Location:
    """One parsed nginx location block: its matcher, and what it does."""

    def __init__(self, modifier: str, path: str, body: str) -> None:
        self.modifier = modifier          # "=", "^~", or "" (plain prefix)
        self.path = path
        self.body = body
        backend = _PROXY_PASS.search(body)
        self.backend = backend.group("backend") if backend else None
        self.returns_404 = bool(re.search(r"return\s+404\s*;", body))

    @property
    def spec(self) -> str:
        """The catalog's ``router_location`` spelling, e.g. ``^~ /approvals/``."""
        return f"{self.modifier} {self.path}".strip()

    @property
    def directives(self) -> str:
        """The body with comments stripped, so prose never satisfies a check."""
        return "\n".join(line.split("#", 1)[0] for line in self.body.splitlines())

    def matches(self, request_path: str) -> bool:
        if self.modifier == "=":
            return request_path == self.path
        return request_path.startswith(self.path)

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<location {self.spec}>"


def _parse_locations() -> list[_Location]:
    """Parse every ``location`` block, in file order, with its body."""
    locations: list[_Location] = []
    for match in _LOCATION.finditer(ROUTER_CONFIG):
        spec = match.group("spec").strip()
        modifier, _, path = spec.partition(" ") if spec.startswith(("=", "^~")) else ("", "", spec)
        depth, index = 1, match.end()
        while depth and index < len(ROUTER_CONFIG):
            depth += {"{": 1, "}": -1}.get(ROUTER_CONFIG[index], 0)
            index += 1
        locations.append(
            _Location(modifier, path.strip(), ROUTER_CONFIG[match.end():index - 1])
        )
    return locations


LOCATIONS = _parse_locations()


def resolve(request_path: str) -> _Location:
    """nginx's location selection, for the subset of matchers this config uses.

    Exact (``=``) wins outright; otherwise the longest matching prefix wins, and
    because there are no regex locations here the ``^~`` modifier changes nothing
    about the outcome. The terminal ``location /`` matches everything, so a
    result always exists.
    """
    for location in LOCATIONS:
        if location.modifier == "=" and location.matches(request_path):
            return location
    prefixes = [
        location for location in LOCATIONS
        if location.modifier != "=" and location.matches(request_path)
    ]
    assert prefixes, f"no location matched {request_path}; is `location /` missing?"
    return max(prefixes, key=lambda location: len(location.path))


def concrete_path(rule: str) -> str:
    """A Flask rule with its converters filled in, e.g. ``/runs/run_1``."""
    return re.sub(r"<[^>]+>", "sample", rule)


EXPOSED = [route for route in CATALOG["routes"] if route["router_exposed"]]
DENIED = [route for route in CATALOG["routes"] if not route["router_exposed"]]


# ---------------------------------------------------------------------------
# Default deny
# ---------------------------------------------------------------------------


def test_the_router_ends_in_an_unconditional_default_deny():
    terminal = LOCATIONS[-1]
    assert terminal.spec == "/", "the last location is not the catch-all"
    assert terminal.returns_404
    assert terminal.backend is None, "the catch-all still proxies somewhere"
    assert CATALOG["router_default_deny_location"] == "location / { return 404; }"


def test_no_other_location_is_a_bare_catch_all():
    """Exactly one location may match everything, and it must be the deny."""
    catch_alls = [location for location in LOCATIONS if location.spec == "/"]
    assert len(catch_alls) == 1


@pytest.mark.parametrize(
    "route", DENIED, ids=[f"{r['method']} {r['rule']}" for r in DENIED],
)
def test_every_denied_route_resolves_to_the_default_deny(route):
    """Including via some other location's prefix — this is the shadowing guard."""
    matched = resolve(concrete_path(route["rule"]))
    assert matched.returns_404, (
        f"{route['method']} {route['rule']} is reachable through {matched.spec}"
    )
    assert matched.backend is None


def test_the_routes_closed_by_this_change_are_actually_closed():
    """Named explicitly, because these two are the reason default-deny exists."""
    for path in ("/admin/reload-policy", "/webhooks/github", "/health/live", "/"):
        assert resolve(path).returns_404, path


# ---------------------------------------------------------------------------
# Allowlist agrees with the catalog, both directions
# ---------------------------------------------------------------------------


def test_configured_locations_and_catalog_locations_are_the_same_set():
    configured = {
        location.spec for location in LOCATIONS if not location.returns_404
    }
    catalogued = {route["router_location"] for route in EXPOSED}
    catalogued |= set(CATALOG["router_only_locations"])
    assert configured == catalogued


def test_router_only_locations_serve_no_backend():
    """A "router-only" location that proxied would be an unclassified route."""
    for spec in CATALOG["router_only_locations"]:
        location = next(item for item in LOCATIONS if item.spec == spec)
        assert location.backend is None, f"{spec} proxies to {location.backend}"


@pytest.mark.parametrize(
    "route", EXPOSED, ids=[f"{r['method']} {r['rule']}" for r in EXPOSED],
)
def test_every_exposed_route_reaches_a_backend_that_serves_its_role(route):
    matched = resolve(concrete_path(route["rule"]))
    assert matched.spec == route["router_location"], (
        f"{route['rule']} declares {route['router_location']} but resolves to {matched.spec}"
    )
    assert matched.backend is not None
    permitted = {BACKEND_FOR_ROLE[role] for role in route["roles"]}
    assert matched.backend in permitted, (
        f"{route['rule']} is routed to {matched.backend}, which serves none of "
        f"{sorted(route['roles'])}"
    )


def test_exposure_is_consistent_across_every_method_on_a_rule():
    """nginx is path-scoped: it cannot expose one method of a rule and deny another.

    If a split is ever genuinely needed the escape hatch is ``limit_except`` in
    the location block, with the catalog declaring the permitted methods. Nothing
    needs it today, so a catalog that claims one is describing a boundary the
    router does not implement.
    """
    by_rule: dict[str, set[bool]] = {}
    for route in CATALOG["routes"]:
        by_rule.setdefault(route["rule"], set()).add(route["router_exposed"])
    contradictory = {rule for rule, values in by_rule.items() if len(values) > 1}
    assert not contradictory


def test_no_exposed_location_shadows_a_route_of_a_different_backend():
    """A prefix location must not swallow a rule that belongs to another service."""
    for route in CATALOG["routes"]:
        matched = resolve(concrete_path(route["rule"]))
        if matched.backend is None:
            continue
        permitted = {BACKEND_FOR_ROLE[role] for role in route["roles"]}
        assert matched.backend in permitted, (
            f"{route['rule']} is swallowed by {matched.spec} -> {matched.backend}"
        )


# ---------------------------------------------------------------------------
# PR3's outage behavior is preserved verbatim
# ---------------------------------------------------------------------------


DIRECTIVES = "\n".join(
    line.split("#", 1)[0] for line in ROUTER_CONFIG.splitlines()
)


def test_pr3_outage_directives_are_intact():
    """These are load-bearing for docs/outage-behavior.md; see PR3.

    Checked against the config with comments stripped: the file *documents* why
    there is no ``error_page`` rewriting, and matching that prose would make the
    assertion pass for the wrong reason.
    """
    assert "proxy_next_upstream off;" in DIRECTIVES
    assert "proxy_connect_timeout 5s;" in DIRECTIVES
    # No error_page rewriting: a backend 503 carrying `policy_not_loaded` must
    # stay distinguishable from a router-level outage.
    assert "error_page" not in DIRECTIVES


def test_router_health_stays_a_liveness_only_answer_from_nginx_itself():
    location = next(item for item in LOCATIONS if item.path == "/router-health")
    assert location.modifier == "="
    assert location.backend is None
    assert "return 200" in location.directives


@pytest.mark.parametrize(
    "path,seconds",
    [("/shell/operations", 930), ("/git/operations", 180), ("/github/operations", 60)],
)
def test_per_route_read_timeouts_still_exceed_their_backend_budgets(path, seconds):
    """A router timeout below the backend's own ceiling manufactures UNKNOWNs."""
    assert f"proxy_read_timeout {seconds}s;" in resolve(path).directives


def test_every_proxying_location_inherits_the_forwarding_headers():
    """The inheritance trap, closed by a test rather than by a comment.

    nginx applies inherited ``proxy_set_header`` directives only to locations
    that define none of their own. The two headers are set once at server level;
    a single per-location ``proxy_set_header`` would silently drop both.
    """
    assert DIRECTIVES.count("proxy_set_header Host $host;") == 1
    assert DIRECTIVES.count("proxy_set_header X-Forwarded-For $remote_addr;") == 1
    for location in LOCATIONS:
        assert "proxy_set_header" not in location.directives, (
            f"{location.spec} defines its own header and loses the inherited ones"
        )


# ---------------------------------------------------------------------------
# The operator boundary is the credential, and it holds
# ---------------------------------------------------------------------------


AGENT_KEY = "agent-secret"
OPERATOR_KEY = "operator-secret"


def _verifier(secret: str) -> str:
    return "sha256:" + hashlib.sha256(secret.encode("utf-8")).hexdigest()


class _ProviderConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/default.yaml"
    VOSCUS_SERVICE_ROLE = "provider_gateway"
    VOSCUS_WORKSPACE_ROOT = None
    VOSCUS_ADMIN_KEY = None
    VOSCUS_GITHUB_TOKEN = "provider-secret"
    VOSCUS_GITHUB_ALLOWED_REPOSITORIES = "owner/repository"
    VOSCUS_AGENT_KEYS = {_verifier(AGENT_KEY): "agent-1"}
    VOSCUS_OPERATOR_KEYS = {_verifier(OPERATOR_KEY): "operator-1"}


OPERATOR_ROUTES = [
    route for route in CATALOG["routes"] if route["classification"] == "operator_only"
]


@pytest.mark.parametrize(
    "route", OPERATOR_ROUTES,
    ids=[f"{r['method']} {r['rule']}" for r in OPERATOR_ROUTES],
)
def test_the_agent_credential_is_rejected_on_every_operator_route(route):
    """Operator routes share the router with the agent by design.

    Port separation would buy nothing — the agent can reach any port nginx
    listens on — so the boundary is the operator credential. That makes this the
    test the whole arrangement rests on, and it presents the agent's key in
    *both* header positions so neither a wrong-header nor a wrong-value path is
    left unchecked.
    """
    client = create_app(_ProviderConfig).test_client()
    path = concrete_path(route["rule"])
    for headers in (
        {"X-Voscus-API-Key": AGENT_KEY},
        {"X-Voscus-Admin-Key": AGENT_KEY},
        {"X-Voscus-API-Key": AGENT_KEY, "X-Voscus-Admin-Key": AGENT_KEY},
    ):
        response = client.open(
            path, method=route["method"], headers={**headers, "Idempotency-Key": "k"},
            json={},
        )
        assert response.status_code in (401, 403), (
            f"{route['method']} {path} accepted an agent credential ({headers}): "
            f"{response.status_code}"
        )


def test_operator_routes_are_reachable_with_the_operator_credential():
    """The control: rejection above is about the credential, not a broken route."""
    client = create_app(_ProviderConfig).test_client()
    response = client.get("/approvals", headers={"X-Voscus-Admin-Key": OPERATOR_KEY})
    assert response.status_code not in (401, 403)
