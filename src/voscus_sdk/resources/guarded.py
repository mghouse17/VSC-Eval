"""Typed resource clients for server-owned guarded executors."""

from __future__ import annotations

from typing import Any, Callable

from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.guarded import (
    FilesystemRequest, FilesystemResult, GitRequest, GitResult, ShellResult, ShellRun,
)
from voscus_sdk.resources.base import Resource

__all__ = ["FilesystemOperations", "ShellOperations", "GitOperations"]


class _GuardedResource(Resource):
    """Common request dispatch for all guarded executor resources."""

    def _execute(  # pylint: disable=too-many-arguments
        self, path: str, operation: Any, parser: Callable[..., Any], *,
        idempotency_key: str | None, project_key: str | None, project_id: str | None,
        session_id: str | None, run_id: str | None,
    ):
        scope = self._project_key(project_key, project_id)
        payload = operation.to_payload()
        if session_id is not None:
            payload["session_id"] = session_id
        if run_id is not None:
            payload["run_id"] = run_id
        response = self._transport.request(
            "POST", path, json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(), project_key=scope,
        )
        return self._parse(response, lambda body, meta: parser(body, meta=meta))


class FilesystemOperations(_GuardedResource):
    """Execute typed filesystem operations in the server-owned workspace."""

    def execute(  # pylint: disable=too-many-arguments
                self, operation: FilesystemRequest, *, idempotency_key: str | None = None,
                project_key: str | None = None,
                project_id: str | None = None, session_id: str | None = None,
                run_id: str | None = None) -> FilesystemResult:
        return self._execute("/filesystem/operations", operation,
                             FilesystemResult.from_response,
                             idempotency_key=idempotency_key,
                             project_key=project_key, project_id=project_id,
                             session_id=session_id, run_id=run_id)


class ShellOperations(_GuardedResource):
    """Execute argv-only shell operations through the server's policy boundary."""

    def execute(  # pylint: disable=too-many-arguments
                self, operation: ShellRun, *, idempotency_key: str | None = None,
                project_key: str | None = None,
                project_id: str | None = None, session_id: str | None = None,
                run_id: str | None = None) -> ShellResult:
        return self._execute("/shell/operations", operation, ShellResult.from_response,
                             idempotency_key=idempotency_key,
                             project_key=project_key, project_id=project_id,
                             session_id=session_id, run_id=run_id)


class GitOperations(_GuardedResource):
    """Execute structured commit and push operations in the configured repository."""

    def execute(  # pylint: disable=too-many-arguments
                self, operation: GitRequest, *, idempotency_key: str | None = None,
                project_key: str | None = None,
                project_id: str | None = None, session_id: str | None = None,
                run_id: str | None = None) -> GitResult:
        return self._execute("/git/operations", operation, GitResult.from_response,
                             idempotency_key=idempotency_key,
                             project_key=project_key, project_id=project_id,
                             session_id=session_id, run_id=run_id)
