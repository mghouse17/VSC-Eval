"""Authenticated typed HTTP boundary for server-owned GitHub mutations."""

from __future__ import annotations

import base64
import binascii
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request

from voscus.agent_runtime.errors import (
    ApprovalPendingError,
    ExecutionCancelledError,
    ExecutionExpiredError,
    ExecutionRejectedError,
    ExecutionTimedOutError,
)
from voscus.capabilities import ActorIdentity
from voscus.db.errors import HierarchyError, TerminalLifecycleLinkError
from voscus.db.lifecycle_service import (
    LifecycleNotFoundError,
    LifecycleTransitionError,
)
from voscus.db.operation_ledger import ReservedScopeError, normalize_project_scope
from voscus.github_gateway.errors import (
    ContentTooLargeError,
    GitHubApiError,
    GitHubGatewayError,
    IdempotencyConflictError,
    ObservationUnavailableError,
    ProtectedResourceError,
    RepositoryNotAllowedError,
)
from voscus.github_gateway.models import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubOperation,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.routes.support import (
    check_agent_api_key,
    inject_request_id,
    load_json_object_request,
    hierarchy_conflict_error,
    read_project_key,
    request_id_error,
    resolve_header_request_id,
)

github_gateway_blueprint = Blueprint("github_gateway", __name__)


class _BadRequest(ValueError):
    pass


def _required_str(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise _BadRequest(f"{key} must be a non-empty string")
    return value


def _optional_str(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _BadRequest(f"{key} must be a string or null")
    return value


def _boolean(data: dict[str, Any], key: str, default: bool = False) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise _BadRequest(f"{key} must be a boolean")
    return value


def _positive_int(data: dict[str, Any], key: str) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise _BadRequest(f"{key} must be a positive integer")
    return value


def _repository(data: dict[str, Any]) -> tuple[str, str]:
    value = _required_str(data, "repository")
    if value.count("/") != 1:
        raise _BadRequest("repository must be owner/repository")
    owner, repository = value.split("/", 1)
    if not owner or not repository:
        raise _BadRequest("repository must be owner/repository")
    return owner, repository


def _only(data: dict[str, Any], fields: set[str]) -> None:
    fields = fields | {"session_id", "run_id"}
    if set(data) != fields and set(data) - fields:
        raise _BadRequest("Request contains unsupported fields")


def _common(data: dict[str, Any]) -> dict[str, str]:
    owner, repository = _repository(data)
    return {"owner": owner, "repository": repository}


def _create_pull(data: dict[str, Any]):
    allowed = {
        "operation", "repository", "title", "head", "base", "body", "draft",
        "expected_head_sha",
    }
    _only(data, allowed)
    return CreatePullRequest(
        **_common(data), title=_required_str(data, "title"),
        head=_required_str(data, "head"), base=_required_str(data, "base"),
        expected_head_sha=_optional_str(data, "expected_head_sha"),
        body=_optional_str(data, "body"), draft=_boolean(data, "draft"),
    )


def _update_pull(data: dict[str, Any]):
    allowed = {
        "operation", "repository", "pull_number", "title", "body", "state", "base",
    }
    _only(data, allowed)
    return UpdatePullRequest(
        **_common(data), pull_number=_positive_int(data, "pull_number"),
        title=_optional_str(data, "title"), body=_optional_str(data, "body"),
        state=_optional_str(data, "state"), base=_optional_str(data, "base"),
    )


def _merge_pull(data: dict[str, Any]):
    allowed = {
        "operation", "repository", "pull_number", "merge_method",
        "expected_head_sha", "commit_title", "commit_message",
    }
    _only(data, allowed)
    return MergePullRequest(
        **_common(data), pull_number=_positive_int(data, "pull_number"),
        merge_method=_required_str(data, "merge_method"),
        expected_head_sha=_required_str(data, "expected_head_sha"),
        commit_title=_optional_str(data, "commit_title"),
        commit_message=_optional_str(data, "commit_message"),
    )


def _delete_branch(data: dict[str, Any]):
    _only(data, {"operation", "repository", "branch", "expected_sha"})
    return DeleteBranch(
        **_common(data), branch=_required_str(data, "branch"),
        expected_sha=_required_str(data, "expected_sha"),
    )


def _update_content(data: dict[str, Any]):
    allowed = {
        "operation", "repository", "path", "branch", "message",
        "content_base64", "expected_sha",
    }
    _only(data, allowed)
    encoded = _required_str(data, "content_base64")
    try:
        content = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise _BadRequest("content_base64 must be valid base64") from exc
    return UpdateRepositoryContent(
        **_common(data), path=_required_str(data, "path"),
        branch=_required_str(data, "branch"), message=_required_str(data, "message"),
        content=content, expected_sha=_optional_str(data, "expected_sha"),
    )


def _trigger_workflow(data: dict[str, Any]):
    _only(data, {"operation", "repository", "workflow_id", "ref", "inputs"})
    inputs = data.get("inputs", {})
    if not isinstance(inputs, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in inputs.items()
    ):
        raise _BadRequest("inputs must be a string-to-string object")
    return TriggerWorkflow(
        **_common(data), workflow_id=_required_str(data, "workflow_id"),
        ref=_required_str(data, "ref"), inputs=dict(inputs),
    )


def _create_release(data: dict[str, Any]):
    allowed = {
        "operation", "repository", "tag_name", "target_commitish", "name", "body",
        "draft", "prerelease",
    }
    _only(data, allowed)
    return CreateRelease(
        **_common(data), tag_name=_required_str(data, "tag_name"),
        target_commitish=_required_str(data, "target_commitish"),
        name=_optional_str(data, "name"), body=_optional_str(data, "body"),
        draft=_boolean(data, "draft"), prerelease=_boolean(data, "prerelease"),
    )


# Keyed by the canonical enum, never by a string literal. The Phase 1 action
# contract test asserts these keys equal set(GitHubOperation) exactly.
_BUILDERS: dict[GitHubOperation, Callable[[dict[str, Any]], Any]] = {
    GitHubOperation.CREATE_PULL_REQUEST: _create_pull,
    GitHubOperation.UPDATE_PULL_REQUEST: _update_pull,
    GitHubOperation.MERGE_PULL_REQUEST: _merge_pull,
    GitHubOperation.DELETE_BRANCH: _delete_branch,
    GitHubOperation.UPDATE_REPOSITORY_CONTENT: _update_content,
    GitHubOperation.TRIGGER_WORKFLOW: _trigger_workflow,
    GitHubOperation.CREATE_RELEASE: _create_release,
}


def _project_scope(request_id: str):
    supplied, header_error = read_project_key(request_id)
    if header_error is not None:
        return None, header_error
    try:
        normalized = normalize_project_scope(supplied)
    except ReservedScopeError:
        return None, request_id_error(
            400, "invalid_project_scope", "Project scope is invalid", request_id,
        )
    return (None if supplied is None else normalized), None


def _lifecycle_linkage(data: dict[str, Any], agent_id: str, request_id: str):
    session_id = _optional_str(data, "session_id")
    run_id = _optional_str(data, "run_id")
    if session_id is None and run_id is None:
        return (None, None, None), None
    lifecycle = current_app.config.get("VOSCUS_LIFECYCLE_SERVICE")
    if lifecycle is None:
        return None, request_id_error(
            503, "lifecycle_unavailable", "Lifecycle linkage is unavailable", request_id,
        )
    project_key, header_error = read_project_key(request_id)
    if header_error is not None:
        return None, header_error
    try:
        linkage = lifecycle.resolve_hierarchy(
            agent_id=agent_id,
            project_scope=project_key,
            session_id=session_id, run_id=run_id, require_active=True,
        )
    except HierarchyError as exc:
        return None, hierarchy_conflict_error(exc, request_id)
    except (LifecycleNotFoundError, LifecycleTransitionError):
        return None, request_id_error(
            409, "invalid_lifecycle_transition",
            "The linked lifecycle is not active", request_id,
        )
    return linkage, None


def _gateway_error(exc: GitHubGatewayError, request_id: str):
    if isinstance(exc, RepositoryNotAllowedError):
        status = 403
    elif isinstance(exc, ProtectedResourceError):
        status = 403
    elif isinstance(exc, ContentTooLargeError):
        status = 413
    elif isinstance(exc, IdempotencyConflictError):
        status = 409
    elif isinstance(exc, ObservationUnavailableError):
        status = 503
    elif isinstance(exc, GitHubApiError):
        status = 502
    else:
        status = 400
    return request_id_error(status, exc.code, exc.public_message, request_id)


@github_gateway_blueprint.post("/github/operations")
def execute_github_operation():  # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    """Execute one allowlisted typed operation with server-owned credentials."""
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    gateway = current_app.config.get("VOSCUS_GITHUB_GATEWAY")
    if gateway is None:
        return request_id_error(
            503, "github_gateway_unavailable", "GitHub gateway is not available", request_id,
        )
    operation_key = request.headers.get("Idempotency-Key", "").strip()
    if not operation_key:
        return request_id_error(
            400, "idempotency_key_required", "Idempotency-Key is required", request_id,
        )
    if len(operation_key) > 256 or not operation_key.isascii() or not operation_key.isprintable():
        return request_id_error(
            400, "invalid_idempotency_key", "Idempotency-Key is invalid", request_id,
        )
    project_id, project_error = _project_scope(request_id)
    if project_error is not None:
        return project_error

    loaded = load_json_object_request(required_fields=("operation", "repository"))
    if loaded.error is not None:
        return inject_request_id(loaded.error, request_id)
    data = loaded.data
    assert data is not None
    # The enum constructor is the boundary's only vocabulary: an operation this
    # gateway does not define never reaches a builder. A KeyError would mean a
    # defined member with no builder, which the contract test makes impossible.
    try:
        builder = _BUILDERS[GitHubOperation(data.get("operation"))]
    except ValueError:
        return request_id_error(
            400, "unsupported_operation", "GitHub operation is not supported", request_id,
        )
    try:
        typed_request = builder(data)
        linkage, linkage_error = _lifecycle_linkage(
            data, auth.principal.id, request_id,
        )
        if linkage_error is not None:
            return linkage_error
        assert linkage is not None
        lifecycle_project_id, session_id, run_id = linkage
        result = gateway.execute(
            typed_request,
            actor=ActorIdentity(actor_type="agent", actor_id=auth.principal.id),
            idempotency_key=operation_key, project_id=project_id,
            wait_for_approval=False,
            lifecycle_project_id=lifecycle_project_id,
            session_id=session_id, run_id=run_id,
        )
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", str(exc), request_id)
    except ApprovalPendingError as exc:
        body = {
            "error": {"code": exc.code, "message": exc.message},
            "approval_id": exc.approval_id,
            "action_id": exc.action_id,
            "decision_id": exc.decision_id,
            "request_id": request_id,
        }
        return jsonify(body), 409
    except (ExecutionRejectedError, ExecutionExpiredError, ExecutionCancelledError) as exc:
        return request_id_error(409, exc.code, exc.message, request_id)
    except ExecutionTimedOutError as exc:
        return request_id_error(504, exc.code, exc.message, request_id)
    # Raised from domain_store._link_hierarchy inside the gateway service's own
    # transaction, which is a LATER transaction than the one the route's
    # resolve_hierarchy check validated in. Neither type is a GitHubGatewayError,
    # so without these two clauses they escape to app.py's catch-all and surface
    # as 500 internal_error instead of the 409 they are.
    except TerminalLifecycleLinkError as exc:
        return request_id_error(
            409, exc.code, "The linked lifecycle is not active", request_id,
        )
    except HierarchyError as exc:
        return hierarchy_conflict_error(exc, request_id)
    except GitHubGatewayError as exc:
        return _gateway_error(exc, request_id)
    return jsonify({**result.to_dict(), "request_id": request_id}), 200
