"""Authenticated HTTP boundary for guarded filesystem, shell, and Git execution."""

from __future__ import annotations

import base64
import binascii
import hashlib
from enum import Enum
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from voscus.approvals.authorization import ApprovalAuthorizationError
from voscus.agent_runtime import RuntimeContext
from voscus.capabilities import ActorIdentity
from voscus.db.errors import HierarchyError, TerminalLifecycleLinkError
from voscus.db.lifecycle_service import (
    LifecycleNotFoundError,
    LifecycleTransitionError,
)
from voscus.db.operation_ledger import ReservedScopeError, normalize_project_scope
from voscus.guarded_files.errors import GuardedFilesystemError
from voscus.guarded_files.models import FilesystemOperation
from voscus.guarded_git.errors import GuardedGitError
from voscus.guarded_git.models import GitOperation
from voscus.guarded_shell.errors import GuardedShellError
from voscus.guarded_shell.models import (
    NetworkDeclaration,
    ShellOperation,
    StdinMode,
    StdinPolicy,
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

guarded_filesystem_blueprint = Blueprint("guarded_filesystem_operations", __name__)
guarded_shell_blueprint = Blueprint("guarded_shell_operations", __name__)
guarded_git_blueprint = Blueprint("guarded_git_operations", __name__)


class _BadRequest(ValueError):
    """A sanitized remote request validation failure."""


def _string(data: dict[str, Any], key: str, *, required: bool = True) -> str | None:
    value = data.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise _BadRequest(f"{key} must be a non-empty string")
    return value


def _boolean(data: dict[str, Any], key: str, default: bool = False) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise _BadRequest(f"{key} must be a boolean")
    return value


def _strings(data: dict[str, Any], key: str) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _BadRequest(f"{key} must be a list of strings")
    return tuple(value)


def _only(data: dict[str, Any], allowed: set[str]) -> None:
    if set(data) - allowed:
        raise _BadRequest("Request contains unsupported fields")


def _context(  # pylint: disable=too-many-return-statements
    capability_key: str, unavailable_code: str
):
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return None, None, None, None, rid_error
    auth = check_agent_api_key()
    if auth.error is not None:
        return None, None, None, None, inject_request_id(auth.error, request_id)
    facade = current_app.config.get(capability_key)
    if facade is None:
        return None, None, None, None, request_id_error(
            503, unavailable_code, "The remote executor is unavailable", request_id,
        )
    key = request.headers.get("Idempotency-Key", "").strip()
    if not key:
        return None, None, None, None, request_id_error(
            400, "idempotency_key_required", "Idempotency-Key is required", request_id,
        )
    if len(key) > 256 or not key.isascii() or not key.isprintable():
        return None, None, None, None, request_id_error(
            400, "invalid_idempotency_key", "Idempotency-Key is invalid", request_id,
        )
    supplied_key, header_error = read_project_key(request_id)
    if header_error is not None:
        return None, None, None, None, header_error
    try:
        scope = normalize_project_scope(supplied_key)
    except ReservedScopeError:
        return None, None, None, None, request_id_error(
            400, "invalid_project_scope", "Project scope is invalid", request_id,
        )
    # The in-process facade ledger is actor-scoped. Bind the authenticated remote
    # project into its opaque key without persisting the caller's project/key text.
    operation_key = "remote:" + hashlib.sha256(f"{scope}\0{key}".encode()).hexdigest()
    assert auth.principal is not None
    actor = ActorIdentity(actor_type="agent", actor_id=auth.principal.id)
    return request_id, facade, actor, operation_key, None


def _load(request_id: str) -> tuple[dict[str, Any] | None, Any]:
    loaded = load_json_object_request(required_fields=("operation",))
    if loaded.error is not None:
        return None, inject_request_id(loaded.error, request_id)
    return loaded.data, None


def _approval(data: dict[str, Any]) -> str | None:
    return _string(data, "approval_id", required=False)


def _runtime_context(
    data: dict[str, Any], actor: ActorIdentity, request_id: str,
) -> tuple[RuntimeContext | None, Any]:
    """Authorize optional Session/Run linkage and return domain correlation ids."""
    session_id = _string(data, "session_id", required=False)
    run_id = _string(data, "run_id", required=False)
    if session_id is None and run_id is None:
        return RuntimeContext(actor=actor), None
    lifecycle = current_app.config.get("VOSCUS_LIFECYCLE_SERVICE")
    if lifecycle is None:
        return None, request_id_error(
            503, "lifecycle_unavailable", "Lifecycle linkage is unavailable", request_id,
        )
    project_key, header_error = read_project_key(request_id)
    if header_error is not None:
        return None, header_error
    try:
        project_id, linked_session, linked_run = lifecycle.resolve_hierarchy(
            agent_id=actor.actor_id,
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
    return RuntimeContext(
        actor=actor, project_id=project_id,
        session_id=linked_session, run_id=linked_run,
    ), None


def _error(exc: Exception, request_id: str):  # pylint: disable=too-many-return-statements
    # Hierarchy and lifecycle-linkage failures are raised by
    # domain_store._link_hierarchy, DEEP inside the runtime dispatch -- long
    # after the route's own pre-dispatch resolve_hierarchy check. Neither is a
    # ValueError, so before they were added to this function's catch tuples they
    # escaped the route entirely and app.py's catch-all answered 500
    # internal_error for what is an ordinary client conflict.
    #
    # TerminalLifecycleLinkError deliberately reuses the code the pre-dispatch
    # check already produces, so a caller sees one contract whether or not it
    # lost the race between validating and linking.
    if isinstance(exc, TerminalLifecycleLinkError):
        return request_id_error(
            409, exc.code, "The linked lifecycle is not active", request_id,
        )
    if isinstance(exc, HierarchyError):
        return hierarchy_conflict_error(exc, request_id)
    if isinstance(exc, ApprovalAuthorizationError):
        return request_id_error(
            409, exc.code, "Approval cannot authorize this operation", request_id
        )
    if isinstance(exc, (GuardedFilesystemError, GuardedShellError, GuardedGitError)):
        if exc.code == "authorization_required":
            return jsonify({
                "error": {"code": "approval_pending", "message": exc.public_message},
                "approval_id": getattr(exc, "approval_id", None),
                "request_id": request_id,
            }), 409
        status = 503 if exc.code == "capability_unavailable" else 400
        if exc.code in {"operation_blocked", "preflight_stale"}:
            status = 409
        return request_id_error(status, exc.code, exc.public_message, request_id)
    if isinstance(exc, _BadRequest):
        return request_id_error(400, "invalid_request", str(exc), request_id)
    return request_id_error(400, "invalid_request", "Request fields failed validation", request_id)


_LINKAGE_FIELDS: frozenset[str] = frozenset({"session_id", "run_id"})


def _coerce_operation(data: dict[str, Any], enum: type[Enum]) -> Any:
    """Resolve the request's ``operation`` to its canonical enum member.

    The enum constructor is the boundary's only vocabulary. Dispatch is then a
    registry keyed by that member, so ``tests/test_action_surface_contract.py``
    can assert the registry's keys equal the enum exactly — a family gaining a
    member without a handler fails a test rather than surfacing as a runtime
    KeyError in production.
    """
    raw = _string(data, "operation")
    try:
        return enum(raw)
    except ValueError as exc:
        raise _BadRequest("operation is not supported") from exc


def _fs_read(facade, data, path, common):
    _only(data, {"operation", "path", "approval_id"} | _LINKAGE_FIELDS)
    return facade.read(path, **common)


def _fs_write(facade, data, path, common):
    _only(data, {
        "operation", "path", "content_base64", "overwrite",
        "create_parents", "approval_id",
    } | _LINKAGE_FIELDS)
    encoded = _string(data, "content_base64")
    try:
        content = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise _BadRequest("content_base64 must be valid base64") from exc
    return facade.write(path, content, overwrite=_boolean(data, "overwrite"),
                        create_parents=_boolean(data, "create_parents"), **common)


def _fs_delete(facade, data, path, common):
    _only(data, {"operation", "path", "recursive", "approval_id"} | _LINKAGE_FIELDS)
    return facade.delete(path, recursive=_boolean(data, "recursive"), **common)


def _fs_mkdir(facade, data, path, common):
    _only(data, {"operation", "path", "create_parents", "approval_id"} | _LINKAGE_FIELDS)
    return facade.mkdir(path, create_parents=_boolean(data, "create_parents"), **common)


def _fs_rename(facade, data, path, common):
    _only(data, {
        "operation", "path", "destination", "overwrite", "create_parents", "approval_id",
    } | _LINKAGE_FIELDS)
    return facade.rename(
        path, _string(data, "destination"), overwrite=_boolean(data, "overwrite"),
        create_parents=_boolean(data, "create_parents"), **common,
    )


def _fs_move(facade, data, path, common):
    _only(data, {
        "operation", "path", "destination", "overwrite", "create_parents",
        "recursive", "approval_id",
    } | _LINKAGE_FIELDS)
    return facade.move(
        path, _string(data, "destination"), overwrite=_boolean(data, "overwrite"),
        create_parents=_boolean(data, "create_parents"),
        recursive=_boolean(data, "recursive"), **common,
    )


# Keyed by the canonical enum, never by a string literal. The contract test
# asserts these keys equal set(FilesystemOperation).
FILESYSTEM_DISPATCH: dict[FilesystemOperation, Any] = {
    FilesystemOperation.READ: _fs_read,
    FilesystemOperation.WRITE: _fs_write,
    FilesystemOperation.DELETE: _fs_delete,
    FilesystemOperation.MKDIR: _fs_mkdir,
    FilesystemOperation.RENAME: _fs_rename,
    FilesystemOperation.MOVE: _fs_move,
}


def _filesystem_call(
    facade: Any, data: dict[str, Any], actor: ActorIdentity, key: str,
    runtime_context: RuntimeContext,
):
    operation = _coerce_operation(data, FilesystemOperation)
    common = {
        "actor": actor, "operation_key": key, "approval_id": _approval(data),
        "runtime_context": runtime_context,
    }
    path = _string(data, "path")
    return FILESYSTEM_DISPATCH[operation](facade, data, path, common)


@guarded_filesystem_blueprint.post("/filesystem/operations")
def execute_filesystem_operation():
    request_id, facade, actor, key, error = _context(
        "VOSCUS_GUARDED_FILESYSTEM", "filesystem_executor_unavailable"
    )
    if error is not None:
        return error
    data, error = _load(request_id)
    if error is not None:
        return error
    try:
        runtime_context, error = _runtime_context(data, actor, request_id)
        if error is not None:
            return error
        assert runtime_context is not None
        result = _filesystem_call(facade, data, actor, key, runtime_context)
        body = result.to_dict()
        if data["operation"] == FilesystemOperation.READ.value:
            content = result.content
            raw = (
                content.encode(result.encoding or "utf-8")
                if isinstance(content, str) else content
            )
            body["content_base64"] = base64.b64encode(raw).decode("ascii")
    except (GuardedFilesystemError, ApprovalAuthorizationError, TerminalLifecycleLinkError,
            HierarchyError, _BadRequest, ValueError) as exc:
        return _error(exc, request_id)
    return jsonify({**body, "request_id": request_id}), 200


def _stdin(data: dict[str, Any]) -> StdinPolicy:
    raw = data.get("stdin", {})
    allowed = {"mode", "data", "data_base64", "encoding", "secret"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise _BadRequest("stdin must be a supported object")
    mode_value = raw.get("mode", "devnull")
    try:
        mode = StdinMode(mode_value)
    except (TypeError, ValueError) as exc:
        raise _BadRequest("stdin.mode is invalid") from exc
    payload: bytes | str | None = None
    if mode is StdinMode.BYTES:
        encoded = raw.get("data_base64")
        if not isinstance(encoded, str):
            raise _BadRequest("stdin.data_base64 is required for bytes mode")
        try:
            payload = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise _BadRequest("stdin.data_base64 must be valid base64") from exc
    elif mode is StdinMode.TEXT:
        payload = raw.get("data")
        if not isinstance(payload, str):
            raise _BadRequest("stdin.data is required for text mode")
    return StdinPolicy(mode=mode, data=payload, encoding=raw.get("encoding", "utf-8"),
                       secret=_boolean(raw, "secret"))


def _shell_run(  # pylint: disable=too-many-locals
    facade: Any, data: dict[str, Any], actor: ActorIdentity, key: str,
    runtime_context: RuntimeContext,
):
    environment = data.get("environment")
    if environment is not None and (not isinstance(environment, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in environment.items())):
        raise _BadRequest("environment must be a string-to-string object")
    network = data.get("declared_network", {})
    network_fields = {"required", "hosts", "ports", "protocols"}
    if not isinstance(network, dict) or set(network) - network_fields:
        raise _BadRequest("declared_network must be a supported object")
    ports = network.get("ports", [])
    valid_ports = isinstance(ports, list) and all(
        isinstance(port, int) and not isinstance(port, bool) for port in ports
    )
    if not valid_ports:
        raise _BadRequest("declared_network.ports must be a list of integers")
    return facade.run(
        _string(data, "executable"), _strings(data, "arguments"), actor=actor,
        operation_key=key, working_directory=data.get("working_directory", "."),
        environment=environment, timeout_seconds=data.get("timeout_seconds"),
        declared_paths=_strings(data, "declared_paths"),
        declared_network=NetworkDeclaration(
            required=_boolean(network, "required"), hosts=_strings(network, "hosts"),
            ports=tuple(ports), protocols=_strings(network, "protocols")),
        stdin_policy=_stdin(data), approval_id=_approval(data),
        runtime_context=runtime_context,
    )


SHELL_DISPATCH: dict[ShellOperation, Any] = {ShellOperation.RUN: _shell_run}


@guarded_shell_blueprint.post("/shell/operations")
def execute_shell_operation():
    request_id, facade, actor, key, error = _context(
        "VOSCUS_GUARDED_SHELL", "shell_executor_unavailable"
    )
    if error is not None:
        return error
    data, error = _load(request_id)
    if error is not None:
        return error
    try:
        _only(data, {"operation", "executable", "arguments", "working_directory",
                     "environment", "timeout_seconds", "declared_paths",
                     "declared_network", "stdin", "approval_id",
                     "session_id", "run_id"})
        runtime_context, error = _runtime_context(data, actor, request_id)
        if error is not None:
            return error
        assert runtime_context is not None
        operation = _coerce_operation(data, ShellOperation)
        result = SHELL_DISPATCH[operation](facade, data, actor, key, runtime_context)
    except (GuardedShellError, ApprovalAuthorizationError, TerminalLifecycleLinkError,
            HierarchyError, _BadRequest, ValueError) as exc:
        return _error(exc, request_id)
    return jsonify({**result.to_dict(), "request_id": request_id}), 200


def _git_commit(facade, data, common):
    _only(data, {"operation", "message", "amend", "approval_id"} | _LINKAGE_FIELDS)
    return facade.commit(_string(data, "message"), amend=_boolean(data, "amend"), **common)


def _git_stage(facade, data, common):
    _only(data, {"operation", "paths", "approval_id"} | _LINKAGE_FIELDS)
    return facade.stage(_strings(data, "paths"), **common)


def _git_push(facade, data, common):
    _only(data, {
        "operation", "remote", "source_ref", "destination_ref", "force",
        "force_with_lease", "caller_expected_remote_oid", "set_upstream", "approval_id",
    } | _LINKAGE_FIELDS)
    return facade.push(
        _string(data, "remote"), _string(data, "source_ref"),
        _string(data, "destination_ref"), force=_boolean(data, "force"),
        force_with_lease=_boolean(data, "force_with_lease"),
        caller_expected_remote_oid=_string(
            data, "caller_expected_remote_oid", required=False
        ),
        set_upstream=_boolean(data, "set_upstream"), **common,
    )


GIT_DISPATCH: dict[GitOperation, Any] = {
    GitOperation.COMMIT: _git_commit,
    GitOperation.STAGE: _git_stage,
    GitOperation.PUSH: _git_push,
}


@guarded_git_blueprint.post("/git/operations")
def execute_git_operation():
    request_id, facade, actor, key, error = _context(
        "VOSCUS_GUARDED_GIT", "git_executor_unavailable"
    )
    if error is not None:
        return error
    data, error = _load(request_id)
    if error is not None:
        return error
    try:
        operation = _coerce_operation(data, GitOperation)
        runtime_context, error = _runtime_context(data, actor, request_id)
        if error is not None:
            return error
        assert runtime_context is not None
        common = {
            "actor": actor, "operation_key": key, "approval_id": _approval(data),
            "runtime_context": runtime_context,
        }
        result = GIT_DISPATCH[operation](facade, data, common)
    except (GuardedGitError, ApprovalAuthorizationError, TerminalLifecycleLinkError,
            HierarchyError, _BadRequest, ValueError) as exc:
        return _error(exc, request_id)
    return jsonify({**result.to_dict(), "request_id": request_id}), 200
