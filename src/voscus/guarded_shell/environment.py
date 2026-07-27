"""Environment classification, dangerous-loader blocking, secret HMAC (S7/S6, D4).

The child environment is built from an allowlist (never inherited wholesale).
Loader/resolution variables are blocked unless policy permits; a requested PATH
never changes the already-resolved executable. Secret values are represented by
keyed HMAC bindings only; ``env_digest`` covers non-secret name=value pairs.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Mapping

from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.models import DANGEROUS_ENV_VARS, EnvironmentAssessment
from voscus.guarded_shell.redaction import hmac_bind, is_secret_name

__all__ = ["assess_environment", "build_child_environment"]


def assess_environment(
    requested: Mapping[str, str] | None, config: GuardedShellConfig
) -> tuple[EnvironmentAssessment, tuple[str, ...]]:
    """Classify a requested environment override.

    Returns the assessment and the tuple of **blocked** (dangerous-loader) names;
    a non-empty blocked tuple is a structural rejection at preflight.
    """
    requested = dict(requested or {})
    resolved_names: list[str] = []
    secret_names: list[str] = []
    loader_names: list[str] = []
    blocked_names: list[str] = []
    secret_bindings: dict[str, str] = {}
    non_secret: dict[str, str] = {}

    for name, value in sorted(requested.items()):
        if name in DANGEROUS_ENV_VARS:
            loader_names.append(name)
            blocked_names.append(name)
            continue
        resolved_names.append(name)
        if is_secret_name(name):
            secret_names.append(name)
            secret_bindings[name] = hmac_bind(config.hmac_key, value)
        else:
            non_secret[name] = value

    digest = hashlib.sha256(
        json.dumps(non_secret, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    assessment = EnvironmentAssessment(
        resolved_names=tuple(resolved_names),
        secret_names=tuple(secret_names),
        blocked_names=tuple(blocked_names),
        loader_names=tuple(loader_names),
        env_digest=digest,
        secret_bindings=secret_bindings,
    )
    return assessment, tuple(blocked_names)


def build_child_environment(
    requested: Mapping[str, str] | None, config: GuardedShellConfig
) -> dict[str, str]:
    """Construct the minimal child environment (allowlist + safe overrides).

    Only names in ``config.env_allowlist`` are inherited from the parent; only
    non-dangerous requested names are added. Never inherits ``os.environ``
    wholesale, and never lets a requested loader/resolution var through.
    """
    child: dict[str, str] = {}
    for name in config.env_allowlist:
        if name in os.environ and name not in DANGEROUS_ENV_VARS:
            child[name] = os.environ[name]
    for name, value in dict(requested or {}).items():
        if name in DANGEROUS_ENV_VARS:
            continue
        child[name] = value
    return child
