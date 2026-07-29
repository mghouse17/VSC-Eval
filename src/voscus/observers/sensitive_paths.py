"""Sensitive-path classification (O4).

Reuses ``guarded_files.sensitivity.classify`` and **unions** it with a supplementary
observer pattern set for CI/deploy/infra/secret paths. No existing sensitivity rule
is redefined. Paths are normalized to repo-relative POSIX form.
"""

from __future__ import annotations

import fnmatch
import posixpath
from types import SimpleNamespace
from typing import Any, Callable, Iterable

__all__ = ["classify_paths", "is_sensitive_path"]

# Imported lazily to avoid an import cycle (the guarded_files package __init__ imports
# the connector normalizers, which import this observer package).
_classify: Callable[..., Any] | None = None


def _sensitivity_classify(path: str, files_config: Any):
    global _classify  # pylint: disable=global-statement
    if _classify is None:
        # pylint: disable=import-outside-toplevel  # lazy import breaks the package cycle
        from voscus.guarded_files.sensitivity import classify
        _classify = classify
    return _classify(path, files_config)

# ``classify`` only reads ``.protected_paths``; a stand-in avoids constructing a
# filesystem config when the connector does not supply one (no filesystem access).
_NO_FILES_CONFIG = SimpleNamespace(protected_paths=())

# Supplementary glob patterns (matched against the normalized repo-relative path).
_GLOB_PATTERNS = (
    ".github/workflows/*", ".github/workflows/**", ".github/*", ".github/**",
    "infra/*", "infra/**", "deploy/*", "deploy/**", "deployment/*", "deployment/**",
    "secrets/*", "secrets/**", "k8s/*", "k8s/**", "kubernetes/*", "kubernetes/**",
    ".env", ".env.*", "*/.env", "*/.env.*",
    "*.tf", "*.tfvars", "*/*.tf", "*/*.tfvars",
)
# Basenames that are sensitive wherever they appear.
_SENSITIVE_BASENAMES = frozenset({
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "cargo.lock", "gemfile.lock", "go.sum", "composer.lock",
})
_BASENAME_GLOBS = ("docker-compose*.yml", "docker-compose*.yaml", "dockerfile*")


def _normalize(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/").lstrip("/"))


def is_sensitive_path(path: str, files_config: Any = None) -> bool:
    """True if a repo-relative path is sensitive (guarded_files rules ∪ observer set)."""
    normalized = _normalize(path)
    if not normalized or normalized == ".":
        return False
    if _sensitivity_classify(normalized, files_config or _NO_FILES_CONFIG).sensitive:
        return True
    if any(fnmatch.fnmatch(normalized, pattern) for pattern in _GLOB_PATTERNS):
        return True
    basename = posixpath.basename(normalized).lower()
    if basename in _SENSITIVE_BASENAMES:
        return True
    return any(fnmatch.fnmatch(basename, pattern) for pattern in _BASENAME_GLOBS)


def classify_paths(paths: Iterable[str], files_config: Any = None) -> tuple[str, ...]:
    """Return the normalized repo-relative subset of ``paths`` that is sensitive."""
    sensitive: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        normalized = _normalize(raw)
        if normalized and normalized not in seen and is_sensitive_path(normalized, files_config):
            seen.add(normalized)
            sensitive.append(normalized)
    return tuple(sensitive)
