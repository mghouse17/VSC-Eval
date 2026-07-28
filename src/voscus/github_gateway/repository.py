"""Repository + ref/path/workflow validation for the GitHub gateway (D4, D11).

Structural, fail-closed validators used by preflight. Repository identity is
canonicalized once (``canonical_repository``) and checked against the allowlist;
branch/ref/tag/path/workflow arguments are validated before they can reach a URL.
"""

from __future__ import annotations

from voscus.github_gateway.config import GitHubGatewayConfig, canonical_repository
from voscus.github_gateway.errors import (
    InvalidRepositoryError,
    InvalidRequestError,
    RepositoryNotAllowedError,
)

__all__ = [
    "require_allowed_repository",
    "validate_ref_name",
    "validate_branch",
    "validate_tag",
    "validate_workflow_id",
    "validate_content_path",
]

_CTRL = {chr(c) for c in range(0x20)} | {"\x7f"}


def require_allowed_repository(
    config: GitHubGatewayConfig, owner: str, repository: str
) -> str:
    """Validate + allowlist an ``owner/repository``; return the canonical form."""
    try:
        canonical = canonical_repository(f"{owner}/{repository}")
    except ValueError as exc:
        raise InvalidRepositoryError(detail=str(exc)) from exc
    if not config.is_repository_allowed(canonical):
        raise RepositoryNotAllowedError()
    return canonical


def _reject_bad_chars(value: str, *, field: str) -> None:
    if not value or value.startswith("-"):
        raise InvalidRequestError(detail=f"{field} must not be empty or option-like")
    if ".." in value or any(ch in _CTRL for ch in value) or " " in value or "\t" in value:
        raise InvalidRequestError(detail=f"{field} contains an invalid character")


def validate_ref_name(name: str, *, field: str = "ref") -> str:
    """Validate a git ref/branch name (conservative ``check-ref-format`` subset)."""
    _reject_bad_chars(name, field=field)
    if any(ch in name for ch in ("~", "^", ":", "?", "*", "[", "\\", "\x00")):
        raise InvalidRequestError(detail=f"{field} contains an invalid character")
    if name.endswith("/") or name.endswith(".lock") or "@{" in name:
        raise InvalidRequestError(detail=f"{field} has an invalid form")
    return name


def validate_branch(name: str) -> str:
    return validate_ref_name(name, field="branch")


def validate_tag(name: str) -> str:
    return validate_ref_name(name, field="tag")


def validate_workflow_id(workflow_id: str) -> str:
    """Validate a workflow file name or numeric id."""
    _reject_bad_chars(workflow_id, field="workflow_id")
    if "/" in workflow_id or "\x00" in workflow_id:
        raise InvalidRequestError(detail="workflow_id must be a file name or numeric id")
    return workflow_id


def validate_content_path(path: str) -> str:
    """Validate a repository content path (no traversal, no leading slash)."""
    if not path or path.startswith("/") or ".." in path.split("/"):
        raise InvalidRequestError(detail="content path is invalid")
    if any(ch in _CTRL for ch in path):
        raise InvalidRequestError(detail="content path contains a control character")
    return path
