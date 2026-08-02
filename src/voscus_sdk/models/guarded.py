"""Standalone typed requests and results for remote guarded executors."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping

__all__ = [
    "FilesystemRequest", "FilesystemRead", "FilesystemWrite", "FilesystemDelete",
    "FilesystemMkdir", "FilesystemRename", "FilesystemMove", "FilesystemResult",
    "ShellRun", "ShellResult", "GitRequest", "GitStage", "GitCommit", "GitPush", "GitResult",
]

# These wire models intentionally expose the complete small operation contracts.
# pylint: disable=missing-class-docstring,too-many-instance-attributes


class FilesystemRequest(Protocol):
    """A closed filesystem request that can produce a wire payload."""

    def to_payload(self) -> dict[str, Any]: ...


def _approval(payload: dict[str, Any], approval_id: str | None) -> dict[str, Any]:
    if approval_id is not None:
        payload["approval_id"] = approval_id
    return payload


@dataclass(frozen=True, kw_only=True)
class FilesystemRead:
    path: str
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "read", "path": self.path}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class FilesystemWrite:
    path: str
    content: bytes
    overwrite: bool = False
    create_parents: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "write", "path": self.path,
                          "content_base64": base64.b64encode(self.content).decode("ascii"),
                          "overwrite": self.overwrite,
                          "create_parents": self.create_parents}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class FilesystemDelete:
    path: str
    recursive: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "delete", "path": self.path,
                          "recursive": self.recursive}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class FilesystemMkdir:
    path: str
    create_parents: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "mkdir", "path": self.path,
                          "create_parents": self.create_parents}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class FilesystemRename:
    path: str
    destination: str
    overwrite: bool = False
    create_parents: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "rename", "path": self.path,
                          "destination": self.destination, "overwrite": self.overwrite,
                          "create_parents": self.create_parents}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class FilesystemMove(FilesystemRename):
    recursive: bool = False

    def to_payload(self) -> dict[str, Any]:
        payload = super().to_payload()
        payload["operation"] = "move"
        payload["recursive"] = self.recursive
        return payload


@dataclass(frozen=True, slots=True)
class FilesystemResult:
    operation: str
    operation_id: str
    decision: str
    source: str
    destination: str | None
    warnings: tuple[str, ...]
    content: bytes | None
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "FilesystemResult":
        data = _result(body, ("operation", "operation_id", "decision", "source"))
        encoded = data.get("content_base64")
        try:
            content = base64.b64decode(encoded, validate=True) if isinstance(encoded, str) else None
        except ValueError as exc:
            raise VoscusValidationError("content_base64 must be valid base64") from exc
        return cls(data["operation"], data["operation_id"], data["decision"],
                   data["source"], data.get("destination"), _warnings(data), content, meta)


@dataclass(frozen=True, kw_only=True)
class ShellRun:
    executable: str
    arguments: tuple[str, ...] = ()
    working_directory: str = "."
    environment: Mapping[str, str] | None = None
    timeout_seconds: float | None = None
    declared_paths: tuple[str, ...] = ()
    network_required: bool = False
    network_hosts: tuple[str, ...] = ()
    network_ports: tuple[int, ...] = ()
    network_protocols: tuple[str, ...] = ()
    stdin: bytes | str | None = None
    stdin_secret: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        stdin: dict[str, Any] = {"mode": "devnull"}
        if isinstance(self.stdin, bytes):
            stdin = {"mode": "bytes", "data_base64": base64.b64encode(self.stdin).decode("ascii")}
        elif isinstance(self.stdin, str):
            stdin = {"mode": "text", "data": self.stdin}
        stdin["secret"] = self.stdin_secret
        payload: dict[str, Any] = {
            "operation": "run", "executable": self.executable,
            "arguments": list(self.arguments), "working_directory": self.working_directory,
            "declared_paths": list(self.declared_paths), "stdin": stdin,
            "declared_network": {"required": self.network_required,
                                 "hosts": list(self.network_hosts),
                                 "ports": list(self.network_ports),
                                 "protocols": list(self.network_protocols)},
        }
        if self.environment is not None:
            payload["environment"] = dict(self.environment)
        if self.timeout_seconds is not None:
            payload["timeout_seconds"] = self.timeout_seconds
        return _approval(payload, self.approval_id)


@dataclass(frozen=True, slots=True)
class ShellResult:
    operation_id: str
    decision: str
    public_outcome: str
    exit_code: int | None
    timed_out: bool
    warnings: tuple[str, ...]
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "ShellResult":
        data = _result(body, ("operation_id", "decision", "public_outcome"))
        if not isinstance(data.get("timed_out"), bool):
            raise VoscusValidationError("timed_out must be a boolean")
        return cls(data["operation_id"], data["decision"], data["public_outcome"],
                   data.get("exit_code"), data["timed_out"], _warnings(data), meta)


class GitRequest(Protocol):
    def to_payload(self) -> dict[str, Any]: ...


@dataclass(frozen=True, kw_only=True)
class GitStage:
    paths: tuple[str, ...]
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "stage", "paths": list(self.paths)}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class GitCommit:
    message: str
    amend: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        return _approval({"operation": "commit", "message": self.message,
                          "amend": self.amend}, self.approval_id)


@dataclass(frozen=True, kw_only=True)
class GitPush:
    remote: str
    source_ref: str
    destination_ref: str
    force: bool = False
    force_with_lease: bool = False
    caller_expected_remote_oid: str | None = None
    set_upstream: bool = False
    approval_id: str | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "operation": "push", "remote": self.remote, "source_ref": self.source_ref,
            "destination_ref": self.destination_ref, "force": self.force,
            "force_with_lease": self.force_with_lease, "set_upstream": self.set_upstream,
        }
        if self.caller_expected_remote_oid is not None:
            payload["caller_expected_remote_oid"] = self.caller_expected_remote_oid
        return _approval(payload, self.approval_id)


@dataclass(frozen=True, slots=True)
class GitResult:
    operation: str
    operation_id: str
    decision: str
    public_outcome: str
    head_before: str | None
    head_after: str | None
    warnings: tuple[str, ...]
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "GitResult":
        data = _result(body, ("operation", "operation_id", "decision", "public_outcome"))
        return cls(data["operation"], data["operation_id"], data["decision"],
                   data["public_outcome"], data.get("head_before"), data.get("head_after"),
                   _warnings(data), meta)


def _result(body: Any, required: tuple[str, ...]) -> Mapping[str, Any]:
    data = as_mapping(body, field="guarded operation result")
    for key in required:
        if not isinstance(data.get(key), str) or not data[key]:
            raise VoscusValidationError(f"{key} must be a non-empty string")
    return data


def _warnings(data: Mapping[str, Any]) -> tuple[str, ...]:
    value = data.get("warnings", [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise VoscusValidationError("warnings must be a list of strings")
    return tuple(value)
