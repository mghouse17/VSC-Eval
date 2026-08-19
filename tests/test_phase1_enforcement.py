"""``VOSCUS_PHASE1_ENFORCEMENT`` refuses to start anything but the supported deployment.

The gate is opt-in, and that is the whole design. Every existing test, every
local development run, and the development monolith set configuration attributes
directly and never touch the secret loader, so they carry no provenance at all.
Refusing on absent provenance unconditionally would break the entire corpus;
accepting absent provenance under enforcement would reopen the hole the gate
exists to close. Enforcement therefore reads provenance as an ordinary,
overridable ``Config`` attribute, and only these tests set it.

``VOSCUS_ENV`` is deliberately not consulted anywhere here. One gate, not two
overlapping notions of "is this production".

Each refusal is asserted through ``create_app`` -- the real composition root, and
the only place a deployment configuration is ever judged.
"""

from __future__ import annotations

import hashlib
from types import MappingProxyType

import pytest

from voscus.app import (
    _PHASE1_FORBIDDEN_SECRETS,
    _PHASE1_REQUIRED_SECRETS,
    _PHASE1_REQUIRED_SECRET_FILES,
    create_app,
)
from voscus.config import Config

SPLIT_ROLES = ("workspace_executor", "provider_gateway", "git_transport_executor")

AGENT_VERIFIER = "sha256:" + hashlib.sha256(b"agent-secret").hexdigest()
OPERATOR_VERIFIER = "sha256:" + hashlib.sha256(b"operator-secret").hexdigest()

# Every credential a Phase 1 deployment can hold. Used to assert that each role
# classifies all of them, so a newly added secret cannot be silently ignored.
KNOWN_CREDENTIALS = frozenset({
    "VOSCUS_AGENT_KEYS",
    "VOSCUS_OPERATOR_KEYS",
    "VOSCUS_SHELL_HMAC_KEY",
    "VOSCUS_GITHUB_TOKEN",
    "VOSCUS_ADMIN_KEY",
})

# Values good enough to satisfy every other startup check, so a refusal under
# test is always attributable to the thing being damaged.
CREDENTIAL_VALUES = {
    "VOSCUS_AGENT_KEYS": {AGENT_VERIFIER: "agent-1"},
    "VOSCUS_OPERATOR_KEYS": {OPERATOR_VERIFIER: "operator-1"},
    "VOSCUS_SHELL_HMAC_KEY": "s" * 32,
    "VOSCUS_GITHUB_TOKEN": "ghp_not_a_real_token",
}

EMPTY_CREDENTIAL = {"VOSCUS_AGENT_KEYS": {}, "VOSCUS_OPERATOR_KEYS": {}}


class _Base(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/default.yaml"
    VOSCUS_WORKERS = 1
    VOSCUS_PHASE1_ENFORCEMENT = True
    VOSCUS_ADMIN_KEY = None
    VOSCUS_AGENT_KEYS: dict[str, str] = {}
    VOSCUS_OPERATOR_KEYS: dict[str, str] = {}
    VOSCUS_SHELL_HMAC_KEY = None
    VOSCUS_GITHUB_TOKEN = None
    VOSCUS_GITHUB_WEBHOOK_SECRET = None
    VOSCUS_GITHUB_ALLOWED_REPOSITORIES = ""
    VOSCUS_WORKSPACE_ROOT = None
    VOSCUS_GIT_HTTPS_TOKEN_FILE = None


def conforming(role: str, tmp_path, **overrides) -> type[Config]:
    """The supported configuration for one role, with optional damage applied.

    Built FROM the deployment tables in ``app.py`` rather than from a second
    hand-written list. A role gaining a required secret would otherwise leave
    this helper quietly constructing an incomplete "conforming" configuration,
    and every refusal test would then pass for the wrong reason.
    """
    required = _PHASE1_REQUIRED_SECRETS[role]
    attributes: dict[str, object] = {
        "VOSCUS_SERVICE_ROLE": role,
        "VOSCUS_SECRET_PROVENANCE": MappingProxyType(
            {setting: "file" for setting in required}
        ),
    }
    for setting in required:
        attributes[setting] = CREDENTIAL_VALUES[setting]
    if role == "provider_gateway":
        attributes["VOSCUS_GITHUB_ALLOWED_REPOSITORIES"] = "owner/repository"
    if role in {"workspace_executor", "git_transport_executor"}:
        attributes["VOSCUS_WORKSPACE_ROOT"] = str(tmp_path)
    for setting in _PHASE1_REQUIRED_SECRET_FILES[role]:
        attributes[setting] = "/run/secrets/git_https_token"
    attributes.update(overrides)
    return type("_RoleConfig", (_Base,), attributes)


def provenance_for(role: str, **changes) -> MappingProxyType:
    record = {setting: "file" for setting in _PHASE1_REQUIRED_SECRETS[role]}
    record.update(changes)
    return MappingProxyType(record)


# ---------------------------------------------------------------------------
# The supported deployment starts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_a_conforming_role_starts_under_enforcement(role, tmp_path):
    """The control. Without it every refusal below could be passing by accident."""
    app = create_app(conforming(role, tmp_path))
    assert app.config["VOSCUS_SERVICE_ROLE"] == role
    assert app.config["VOSCUS_PHASE1_ENFORCEMENT"] is True


def test_the_gate_is_off_by_default_and_development_is_unaffected():
    """Ordinary local development is nonconforming, not broken.

    This asserts the exact combination that must keep working: enforcement off,
    role=all, and no secret provenance whatsoever.
    """
    assert Config.VOSCUS_PHASE1_ENFORCEMENT is False

    class _Development(_Base):
        VOSCUS_PHASE1_ENFORCEMENT = False
        VOSCUS_SERVICE_ROLE = "all"

    app = create_app(_Development)
    assert app.config["VOSCUS_SERVICE_ROLE"] == "all"
    assert not app.config["VOSCUS_SECRET_PROVENANCE"]


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


def test_the_development_monolith_is_refused(tmp_path):
    config = conforming("workspace_executor", tmp_path, VOSCUS_SERVICE_ROLE="all")
    with pytest.raises(RuntimeError, match="role=all is the development monolith"):
        create_app(config)


def test_an_invalid_role_is_refused_before_enforcement_runs(tmp_path):
    """``_service_role`` owns this refusal, and enforcement must not mask it."""
    config = conforming(
        "workspace_executor", tmp_path, VOSCUS_SERVICE_ROLE="everything",
    )
    with pytest.raises(RuntimeError, match="VOSCUS_SERVICE_ROLE is invalid"):
        create_app(config)


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_a_reusable_admin_key_is_refused(role, tmp_path):
    config = conforming(role, tmp_path, VOSCUS_ADMIN_KEY="reusable-secret")
    with pytest.raises(RuntimeError, match="reusable admin key"):
        create_app(config)


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_a_non_sha256_verifier_is_refused(role, tmp_path):
    config = conforming(
        role, tmp_path, VOSCUS_AGENT_KEYS={"plaintext-key": "agent-1"},
    )
    with pytest.raises(RuntimeError, match="require SHA-256 verifiers"):
        create_app(config)


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_a_required_secret_with_missing_provenance_is_refused(role, tmp_path):
    """Absent provenance is a failure, never an absence that is therefore fine.

    The secret is present and correct in every case here; only the record of
    where it came from is missing. A value that reached the configuration without
    passing through the loader has an origin nothing can vouch for, and "unknown"
    must not be allowed to read as "fine".
    """
    for setting in sorted(_PHASE1_REQUIRED_SECRETS[role]):
        record = {
            name: "file" for name in _PHASE1_REQUIRED_SECRETS[role] if name != setting
        }
        config = conforming(
            role, tmp_path, VOSCUS_SECRET_PROVENANCE=MappingProxyType(record),
        )
        with pytest.raises(RuntimeError, match=f"file-backed provenance for {setting}"):
            create_app(config)


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_an_environment_supplied_secret_is_refused(role, tmp_path):
    """A secret read from the environment is visible to `docker inspect`."""
    for setting in sorted(_PHASE1_REQUIRED_SECRETS[role]):
        config = conforming(
            role, tmp_path, VOSCUS_SECRET_PROVENANCE=provenance_for(role, **{setting: "env"}),
        )
        with pytest.raises(RuntimeError, match="supplied through the environment"):
            create_app(config)


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_a_missing_required_secret_is_refused(role, tmp_path):
    for setting in sorted(_PHASE1_REQUIRED_SECRETS[role]):
        config = conforming(
            role, tmp_path, **{setting: EMPTY_CREDENTIAL.get(setting)},
        )
        with pytest.raises(RuntimeError, match=f"requires {setting}"):
            create_app(config)


@pytest.mark.parametrize("role", SPLIT_ROLES)
def test_a_file_backed_secret_held_by_the_wrong_role_is_refused(role, tmp_path):
    """The case a globally scoped rule would wave straight through.

    Each secret here is impeccably file-backed. It is simply held by a role that
    must not have it -- which is the entire point of splitting the roles, and
    exactly what "every secret present must be file-backed" fails to catch.

    ``VOSCUS_ADMIN_KEY`` is excluded because ``_service_role`` refuses it first,
    under its own message; it has a dedicated test above.

    Attribution is established by a CONTROL rather than by matching the refusal
    text. Some of these are caught by the older ``_service_role`` checks and some
    by ``_enforce_phase1``, with different wording -- and a message assertion
    would be testing which layer happened to fire rather than the property that
    matters. Starting the identical configuration with the offending credential
    removed proves the refusal is caused by that credential and nothing else.
    """
    forbidden = sorted(_PHASE1_FORBIDDEN_SECRETS[role] - {"VOSCUS_ADMIN_KEY"})
    assert forbidden, f"{role} declares no forbidden secret to test"
    for setting in forbidden:
        held = conforming(
            role, tmp_path,
            VOSCUS_SECRET_PROVENANCE=provenance_for(role, **{setting: "file"}),
            **{setting: CREDENTIAL_VALUES[setting]},
        )
        with pytest.raises(RuntimeError):
            create_app(held)
        assert create_app(conforming(role, tmp_path)).config[
            "VOSCUS_SERVICE_ROLE"
        ] == role, f"the control failed; the {setting} refusal is unattributable"


def test_the_git_transport_requires_an_absolute_secret_file_path(tmp_path):
    """Its token is a path, never a value, so the path is what can be required."""
    role = "git_transport_executor"
    missing = conforming(role, tmp_path, VOSCUS_GIT_HTTPS_TOKEN_FILE=None)
    with pytest.raises(RuntimeError, match="requires VOSCUS_GIT_HTTPS_TOKEN_FILE"):
        create_app(missing)

    relative = conforming(
        role, tmp_path, VOSCUS_GIT_HTTPS_TOKEN_FILE="secrets/git_https_token",
    )
    with pytest.raises(RuntimeError, match="must be an absolute path"):
        create_app(relative)


# ---------------------------------------------------------------------------
# The deployment tables themselves
# ---------------------------------------------------------------------------


def test_the_deployment_tables_cover_exactly_the_split_roles():
    for table in (_PHASE1_REQUIRED_SECRETS, _PHASE1_FORBIDDEN_SECRETS,
                  _PHASE1_REQUIRED_SECRET_FILES):
        assert set(table) == set(SPLIT_ROLES)


def test_no_role_both_requires_and_forbids_the_same_secret():
    for role in SPLIT_ROLES:
        overlap = _PHASE1_REQUIRED_SECRETS[role] & _PHASE1_FORBIDDEN_SECRETS[role]
        assert not overlap, f"{role} both requires and forbids {sorted(overlap)}"


def test_every_credential_is_classified_by_every_role():
    """A new secret must be required or forbidden somewhere, never just ignored.

    Without this, adding a credential to ``config.py`` and mounting it into the
    wrong container would pass enforcement in silence.
    """
    for role in SPLIT_ROLES:
        classified = _PHASE1_REQUIRED_SECRETS[role] | _PHASE1_FORBIDDEN_SECRETS[role]
        missing = sorted(KNOWN_CREDENTIALS - classified)
        assert not missing, f"{role} classifies neither way: {missing}"


def test_every_mutation_surface_role_requires_the_agent_credential():
    """Every role authenticates the agent; none may be reachable without a key."""
    for role in SPLIT_ROLES:
        assert "VOSCUS_AGENT_KEYS" in _PHASE1_REQUIRED_SECRETS[role]


def test_only_the_provider_gateway_may_hold_the_github_token():
    holders = [
        role for role in SPLIT_ROLES
        if "VOSCUS_GITHUB_TOKEN" not in _PHASE1_FORBIDDEN_SECRETS[role]
    ]
    assert holders == ["provider_gateway"]
    assert "VOSCUS_GITHUB_TOKEN" in _PHASE1_REQUIRED_SECRETS["provider_gateway"]


def test_enforcement_never_mutates_shared_state():
    """One resolved application must not be able to alter another.

    The suite builds many apps in one process, so a module-level or class-level
    provenance dict mutated at runtime would leak across them.
    """
    assert isinstance(Config.VOSCUS_SECRET_PROVENANCE, MappingProxyType)
    with pytest.raises(TypeError):
        Config.VOSCUS_SECRET_PROVENANCE["VOSCUS_AGENT_KEYS"] = "env"
