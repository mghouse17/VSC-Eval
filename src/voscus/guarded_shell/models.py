"""Typed models for the guarded shell capability.

Frozen dataclasses validated in ``__post_init__`` (codebase convention). The
request carries untrusted caller intent; assessment models carry only
independently-derived facts. **No model stores raw command output, secret argv
tokens, secret environment values, or raw stdin bytes** — secrets are represented
by presence flags + locations + keyed HMAC bindings only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from voscus.guarded_shell.errors import InvalidRequestError

__all__ = [
    "ShellOperation",
    "InterpreterMode",
    "StdinMode",
    "TerminationStatus",
    "DriftCoverage",
    "ShellExecutionState",
    "ShellPublicOutcome",
    "NetworkDeclaration",
    "StdinPolicy",
    "ShellActionRequest",
    "ExecutableAssessment",
    "ArgumentAssessment",
    "EnvironmentAssessment",
    "NetworkAssessment",
    "PrivilegeAssessment",
    "DeclaredPathFact",
    "DriftResult",
    "ShellPreflightAssessment",
    "ShellExecutionResult",
    "DANGEROUS_ENV_VARS",
    "SHELL_INTERPRETERS",
]

# Interpreters whose command-string flags mean "run arbitrary code".
SHELL_INTERPRETERS: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell",
     "powershell.exe", "pwsh", "pwsh.exe"}
)

# Loader / resolution / startup env vars blocked unless policy permits.
DANGEROUS_ENV_VARS: frozenset[str] = frozenset(
    {"PATH", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
     "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "BASH_ENV", "ENV", "PROMPT_COMMAND",
     "COMSPEC", "PATHEXT", "GIT_SSH_COMMAND", "SSH_ASKPASS"}
)


class ShellOperation(str, Enum):
    """The guarded shell operations.

    Exactly one today. It exists as an enum for the same reason
    ``FilesystemOperation``, ``GitOperation`` and ``GitHubOperation`` do: the
    Phase 1 action catalog is validated against the canonical operation sets, and
    a family whose set lives only in an inline string comparison at the HTTP
    boundary cannot be validated at all — it would have to be hand-maintained in
    the catalog, which is exactly what the contract forbids.
    """

    RUN = "run"


class InterpreterMode(str, Enum):
    """How an interpreter executable is being invoked."""

    NOT_INTERPRETER = "not_interpreter"
    SCRIPT_FILE = "script_file"
    MODULE = "module"
    INLINE_CODE = "inline_code"
    INTERACTIVE = "interactive"
    SHELL_COMMAND = "shell_command"


class StdinMode(str, Enum):
    """Supported stdin sources (S11)."""

    DEVNULL = "devnull"
    BYTES = "bytes"
    TEXT = "text"


class TerminationStatus(str, Enum):
    """Confidence in process-tree termination (S5)."""

    NOT_APPLICABLE = "not_applicable"
    VERIFIED = "verified"
    BEST_EFFORT = "best_effort"
    UNKNOWN = "unknown"


class DriftCoverage(str, Enum):
    """Honest coverage of filesystem-drift observation (S7)."""

    COMPLETE = "complete"
    TRACKED_PLUS_MANIFEST = "tracked_plus_manifest"
    DECLARED_ONLY = "declared_only"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class ShellExecutionState(str, Enum):
    """Fine-grained internal lifecycle state for reconciliation (S3/S10)."""

    NOT_STARTED = "not_started"
    STARTED_AUDIT_COMMITTED = "started_audit_committed"
    SPAWN_FAILED = "spawn_failed"
    PROCESS_RUNNING = "process_running"
    PROCESS_EXITED_SUCCESS = "process_exited_success"
    PROCESS_EXITED_FAILURE = "process_exited_failure"
    TIMED_OUT = "timed_out"
    TERMINATION_UNVERIFIED = "termination_unverified"
    TERMINAL_AUDIT_FAILED = "terminal_audit_failed"
    STATE_UNKNOWN = "state_unknown"


class ShellPublicOutcome(str, Enum):
    """Stable, smaller public outcome exposed on the result."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    NOT_EXECUTED = "not_executed"
    AUDIT_INCOMPLETE = "audit_incomplete"


@dataclass(frozen=True, kw_only=True)
class NetworkDeclaration:
    """Declared network intent (trusted as policy input; not independently observed)."""

    required: bool = False
    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    protocols: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "required": self.required,
            "hosts": list(self.hosts),
            "ports": list(self.ports),
            "protocols": list(self.protocols),
        }


@dataclass(frozen=True, kw_only=True)
class StdinPolicy:
    """Strict Phase-1 stdin contract (S11): DEVNULL / bounded bytes / bounded text.

    ``data`` is transient (never stored in payload/audit/fingerprint); only a
    content hash or secret HMAC binding is persisted.
    """

    mode: StdinMode = StdinMode.DEVNULL
    data: bytes | str | None = None
    encoding: str = "utf-8"
    secret: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.mode, StdinMode):
            raise InvalidRequestError(detail="stdin mode must be a StdinMode")
        if self.mode is StdinMode.DEVNULL:
            if self.data is not None:
                raise InvalidRequestError(detail="DEVNULL stdin accepts no data")
        elif self.mode is StdinMode.BYTES:
            if not isinstance(self.data, bytes):
                raise InvalidRequestError(detail="bytes stdin requires bytes data")
        elif self.mode is StdinMode.TEXT:
            if not isinstance(self.data, str):
                raise InvalidRequestError(detail="text stdin requires str data")

    def content_bytes(self) -> bytes:
        """Return the stdin payload as bytes (empty for DEVNULL)."""
        if self.data is None:
            return b""
        if isinstance(self.data, bytes):
            return self.data
        return self.data.encode(self.encoding)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class ShellActionRequest:
    """Untrusted caller intent for one guarded shell execution (argv-only, S1)."""

    executable: str
    arguments: tuple[str, ...] = ()
    working_directory: str = "."
    environment: Mapping[str, str] | None = None
    timeout_seconds: float | None = None
    declared_paths: tuple[str, ...] = ()
    declared_network: NetworkDeclaration = field(default_factory=NetworkDeclaration)
    stdin_policy: StdinPolicy = field(default_factory=StdinPolicy)
    requested_privilege: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.executable, str) or not self.executable.strip():
            raise InvalidRequestError(detail="executable must be a non-empty string")
        if not isinstance(self.arguments, tuple) or not all(
            isinstance(a, str) for a in self.arguments
        ):
            raise InvalidRequestError(detail="arguments must be a tuple of strings")
        if not isinstance(self.working_directory, str) or not self.working_directory:
            raise InvalidRequestError(detail="working_directory must be a string")
        if not isinstance(self.declared_paths, tuple):
            raise InvalidRequestError(detail="declared_paths must be a tuple")
        if not isinstance(self.declared_network, NetworkDeclaration):
            raise InvalidRequestError(detail="declared_network must be a NetworkDeclaration")
        if not isinstance(self.stdin_policy, StdinPolicy):
            raise InvalidRequestError(detail="stdin_policy must be a StdinPolicy")
        if self.timeout_seconds is not None and (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or self.timeout_seconds <= 0
        ):
            raise InvalidRequestError(detail="timeout_seconds must be a positive number")

    def argv(self) -> list[str]:
        """Full argv list (executable + arguments)."""
        return [self.executable, *self.arguments]


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class ExecutableAssessment:
    """Independently derived executable identity + trust."""

    requested: str
    resolved_path: str | None
    exists: bool
    is_file: bool
    device: int | None = None
    inode: int | None = None
    size: int | None = None
    mtime_ns: int | None = None
    sha256: str | None = None
    hash_status: str = "not_applicable"
    trusted: bool = False
    in_workspace: bool = False
    workspace_relative: str | None = None
    interpreter_mode: InterpreterMode = InterpreterMode.NOT_INTERPRETER
    script_path: str | None = None
    script_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return an audit-safe representation."""
        return {
            "resolved_path": self.resolved_path,
            "exists": self.exists,
            "is_file": self.is_file,
            "device": self.device,
            "inode": self.inode,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "sha256": self.sha256,
            "hash_status": self.hash_status,
            "trusted": self.trusted,
            "in_workspace": self.in_workspace,
            "workspace_relative": self.workspace_relative,
            "interpreter_mode": self.interpreter_mode.value,
            "script_path": self.script_path,
            "script_sha256": self.script_sha256,
        }


@dataclass(frozen=True, kw_only=True)
class ArgumentAssessment:
    """Independently derived argv facts (secret tokens redacted)."""

    redacted_argv: tuple[str, ...]
    secret_indexes: tuple[int, ...] = ()
    interpreted_paths: tuple[str, ...] = ()
    interpreted_urls: tuple[str, ...] = ()
    interpreted_packages: tuple[str, ...] = ()
    has_nul: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return an audit-safe representation (no secret values)."""
        return {
            "redacted_argv": list(self.redacted_argv),
            "secret_indexes": list(self.secret_indexes),
            "interpreted_paths": list(self.interpreted_paths),
            "interpreted_urls": list(self.interpreted_urls),
            "interpreted_packages": list(self.interpreted_packages),
            "has_nul": self.has_nul,
        }


@dataclass(frozen=True, kw_only=True)
class EnvironmentAssessment:
    """Environment classification + secret bindings (no secret values)."""

    resolved_names: tuple[str, ...]
    secret_names: tuple[str, ...] = ()
    blocked_names: tuple[str, ...] = ()
    loader_names: tuple[str, ...] = ()
    env_digest: str = ""
    secret_bindings: Mapping[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return an audit-safe representation (names + digest only)."""
        return {
            "resolved_names": list(self.resolved_names),
            "secret_names": list(self.secret_names),
            "blocked_names": list(self.blocked_names),
            "loader_names": list(self.loader_names),
            "env_digest": self.env_digest,
        }


@dataclass(frozen=True, kw_only=True)
class NetworkAssessment:
    """Declared network (observed is always unknown this phase, S7)."""

    required: bool
    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    protocols: tuple[str, ...] = ()
    observed: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "required": self.required,
            "hosts": list(self.hosts),
            "ports": list(self.ports),
            "protocols": list(self.protocols),
            "observed": self.observed,
        }


@dataclass(frozen=True, kw_only=True)
class PrivilegeAssessment:
    """Privilege-escalation findings."""

    escalation_requested: bool
    running_as_root: bool
    tokens: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "escalation_requested": self.escalation_requested,
            "running_as_root": self.running_as_root,
            "tokens": list(self.tokens),
        }


@dataclass(frozen=True, kw_only=True)
class DeclaredPathFact:
    """Assessment of one declared path (reuses guarded_files classification)."""

    workspace_relative: str | None
    inside_workspace: bool
    exists: bool
    sensitive: bool
    sensitive_category: str | None
    git_tracked: bool
    protected_voscus: bool

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "workspace_relative": self.workspace_relative,
            "inside_workspace": self.inside_workspace,
            "exists": self.exists,
            "sensitive": self.sensitive,
            "sensitive_category": self.sensitive_category,
            "git_tracked": self.git_tracked,
            "protected_voscus": self.protected_voscus,
        }


@dataclass(frozen=True, kw_only=True)
class DriftResult:
    """Bounded, honest filesystem-drift observation (S7/M3)."""

    drift_detected: bool
    drift_coverage: DriftCoverage
    drift_truncated: bool
    new_paths: tuple[str, ...] = ()
    deleted_paths: tuple[str, ...] = ()
    modified_paths: tuple[str, ...] = ()

    @property
    def changed_paths(self) -> tuple[str, ...]:
        return tuple(sorted({*self.new_paths, *self.deleted_paths, *self.modified_paths}))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "drift_detected": self.drift_detected,
            "drift_coverage": self.drift_coverage.value,
            "drift_truncated": self.drift_truncated,
            "new_paths": list(self.new_paths),
            "deleted_paths": list(self.deleted_paths),
            "modified_paths": list(self.modified_paths),
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class ShellPreflightAssessment:
    """Consolidated, side-effect-free assessment consumed by the executor."""

    request: ShellActionRequest
    actor: Any  # ActorIdentity (shared); avoids a hard import cycle
    executable: ExecutableAssessment
    arguments: ArgumentAssessment
    environment: EnvironmentAssessment
    network: NetworkAssessment
    privilege: PrivilegeAssessment
    working_dir_relative: str | None
    working_dir_git_tracked: bool
    declared_path_facts: tuple[DeclaredPathFact, ...]
    sensitive: bool
    destructive: bool
    filesystem_mutation: bool
    git_sensitive: bool
    secrets_present: bool
    interpreter_mode: InterpreterMode
    category: str
    action_type: str
    execution_scope: str
    request_fingerprint: str
    assessment_fingerprint: str
    stdin_binding: str
    drift_coverage_plan: DriftCoverage
    warnings: tuple[str, ...] = ()
    risk_factors: tuple[str, ...] = ()

    def to_audit_metadata(self) -> dict[str, Any]:
        """Return audit-safe metadata (no output, secrets, or raw argv/env values)."""
        return {
            "executable": self.executable.to_dict(),
            "arguments": self.arguments.to_dict(),
            "environment": self.environment.to_dict(),
            "network": self.network.to_dict(),
            "privilege": self.privilege.to_dict(),
            "working_dir_relative": self.working_dir_relative,
            "working_dir_git_tracked": self.working_dir_git_tracked,
            "declared_path_facts": [f.to_dict() for f in self.declared_path_facts],
            "sensitive": self.sensitive,
            "destructive": self.destructive,
            "filesystem_mutation": self.filesystem_mutation,
            "git_sensitive": self.git_sensitive,
            "secrets_present": self.secrets_present,
            "interpreter_mode": self.interpreter_mode.value,
            "category": self.category,
            "action_type": self.action_type,
            "execution_scope": self.execution_scope,
            "request_fingerprint": self.request_fingerprint,
            "assessment_fingerprint": self.assessment_fingerprint,
            "stdin_binding": self.stdin_binding,
            "drift_coverage_plan": self.drift_coverage_plan.value,
            "warnings": list(self.warnings),
            "risk_factors": list(self.risk_factors),
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class ShellExecutionResult:
    """Typed public result of a guarded shell execution."""

    operation_id: str
    decision: str
    warnings: tuple[str, ...]
    executable: str
    public_outcome: ShellPublicOutcome
    exit_code: int | None
    duration_seconds: float
    timed_out: bool
    termination_status: TerminationStatus
    stdout_summary: str
    stderr_summary: str
    stdout_sha256: str
    stderr_sha256: str
    captured_bytes: int
    observed_bytes: int
    line_count: int
    truncated: bool
    filesystem_drift: DriftResult
    network_summary: dict[str, Any]
    audit_outcome: ShellExecutionState

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation (never raw output)."""
        return {
            "operation_id": self.operation_id,
            "decision": self.decision,
            "warnings": list(self.warnings),
            "executable": self.executable,
            "public_outcome": self.public_outcome.value,
            "exit_code": self.exit_code,
            "duration_seconds": self.duration_seconds,
            "timed_out": self.timed_out,
            "termination_status": self.termination_status.value,
            "stdout_sha256": self.stdout_sha256,
            "stderr_sha256": self.stderr_sha256,
            "captured_bytes": self.captured_bytes,
            "observed_bytes": self.observed_bytes,
            "line_count": self.line_count,
            "truncated": self.truncated,
            "filesystem_drift": self.filesystem_drift.to_dict(),
            "network_summary": self.network_summary,
            "audit_outcome": self.audit_outcome.value,
        }
