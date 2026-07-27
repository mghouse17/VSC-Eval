"""Centralized, extensible sensitive-path classifier (D6, R10).

One classifier, one rule table — sensitivity checks are never scattered across
the operation wrappers. Categories distinguish secret-implying paths
(``credential``/``private_key``/``auth_config`` — which map to the connector
observation ``secrets_detected`` signal and block reads) from
sensitive-but-not-secret paths (policy/audit/database/version_control/
voscus_state), which are protected structurally and via payload facts but are
never labelled a "detected secret".

Matching is case-insensitive (fail-closed: ``.ENV`` is treated like ``.env``)
and never inspects file contents.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Callable

from voscus.guarded_files.config import GuardedFilesystemConfig, VOSCUS_STATE_DIRNAME
from voscus.guarded_files.models import SensitivityAssessment, SensitivityCategory

__all__ = ["classify", "SensitivityRule"]


@dataclass(frozen=True)
class SensitivityRule:
    """One sensitivity rule: an id, category, human reason, and a matcher."""

    rule_id: str
    category: SensitivityCategory
    reason: str
    matches: Callable[[str, tuple[str, ...]], bool]


def _basename_glob(*patterns: str) -> Callable[[str, tuple[str, ...]], bool]:
    lowered = tuple(p.lower() for p in patterns)

    def _match(basename: str, _components: tuple[str, ...]) -> bool:
        return any(fnmatch.fnmatch(basename, pat) for pat in lowered)

    return _match


def _has_component(*names: str) -> Callable[[str, tuple[str, ...]], bool]:
    wanted = frozenset(n.lower() for n in names)

    def _match(_basename: str, components: tuple[str, ...]) -> bool:
        return bool(wanted.intersection(components))

    return _match


# Ordered rule table — first match wins. Secret-implying categories first so a
# credential is never downgraded to a weaker category.
_RULES: tuple[SensitivityRule, ...] = (
    SensitivityRule(
        "private-key-file",
        SensitivityCategory.PRIVATE_KEY,
        "Private key material must not be exposed.",
        _basename_glob(
            "*.pem", "*.key", "*.p12", "*.pfx",
            "id_rsa", "id_ed25519", "id_dsa", "id_ecdsa",
        ),
    ),
    SensitivityRule(
        "ssh-directory",
        SensitivityCategory.PRIVATE_KEY,
        "SSH keys and config are private key material.",
        _has_component(".ssh", ".gnupg"),
    ),
    SensitivityRule(
        "env-file",
        SensitivityCategory.CREDENTIAL,
        "Environment files may contain secrets.",
        _basename_glob(".env", ".env.*", "*.env"),
    ),
    SensitivityRule(
        "credential-file",
        SensitivityCategory.CREDENTIAL,
        "Credential files may contain secrets.",
        _basename_glob(
            "credentials.json",
            "service-account*.json",
            "secrets.*",
            "secret.*",
            "token.*",
            "tokens.*",
            "docker-config.json",
            ".npmrc",
            ".pypirc",
            ".netrc",
        ),
    ),
    SensitivityRule(
        "cloud-auth-directory",
        SensitivityCategory.AUTH_CONFIG,
        "Cloud provider credential directories hold auth material.",
        _has_component(".aws", ".kube"),
    ),
    SensitivityRule(
        "kubeconfig",
        SensitivityCategory.AUTH_CONFIG,
        "Kubeconfig grants cluster access.",
        _basename_glob("kubeconfig"),
    ),
    SensitivityRule(
        "voscus-state",
        SensitivityCategory.VOSCUS_STATE,
        "Voscus internal state is protected.",
        _has_component(VOSCUS_STATE_DIRNAME),
    ),
    SensitivityRule(
        "git-directory",
        SensitivityCategory.VERSION_CONTROL,
        "The .git directory controls repository integrity.",
        _has_component(".git"),
    ),
    SensitivityRule(
        "policy-file",
        SensitivityCategory.POLICY,
        "Policy definitions govern enforcement decisions.",
        _has_component("policies"),
    ),
    SensitivityRule(
        "database-file",
        SensitivityCategory.DATABASE,
        "Database files hold governance and application state.",
        _basename_glob("*.db", "*.sqlite", "*.sqlite3"),
    ),
    SensitivityRule(
        "audit-file",
        SensitivityCategory.AUDIT,
        "Audit data is tamper-evident and protected.",
        _basename_glob("*audit*.db", "*audit*.log", "audit*.json"),
    ),
)


def classify(
    workspace_relative: str | None, config: GuardedFilesystemConfig
) -> SensitivityAssessment:
    """Classify a workspace-relative POSIX path.

    Returns a non-sensitive assessment for ``None`` (unresolved) or a normal
    path. Extra ``protected_paths`` from config are matched as prefixes and
    reported under the ``voscus_state`` category (operator-defined protection).
    """
    if not workspace_relative or workspace_relative == ".":
        return SensitivityAssessment(sensitive=False)

    normalized = workspace_relative.lower().strip("/")
    components = tuple(c for c in normalized.split("/") if c)
    basename = components[-1] if components else ""

    for rule in _RULES:
        if rule.matches(basename, components):
            return SensitivityAssessment(
                sensitive=True,
                category=rule.category,
                matched_rule=rule.rule_id,
                reason=rule.reason,
            )

    for protected in config.protected_paths:
        prot = protected.lower().strip("/")
        if prot and (normalized == prot or normalized.startswith(prot + "/")):
            return SensitivityAssessment(
                sensitive=True,
                category=SensitivityCategory.VOSCUS_STATE,
                matched_rule="configured-protected-path",
                reason="Operator-configured protected path.",
            )

    return SensitivityAssessment(sensitive=False)
