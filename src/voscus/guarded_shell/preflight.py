"""Side-effect-free preflight: structural rejection + consolidated assessment.

Runs the assessors, performs the layer-1 structural rejections (S1/S3/S4/S7/S8/
S11), derives the action_type-by-risk and category, and assembles the
``ShellPreflightAssessment`` (including both fingerprints). It never spawns a
process.
"""

from __future__ import annotations

import os

from voscus.capabilities import ActorIdentity
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_shell import arguments as arguments_mod
from voscus.guarded_shell import filesystem as filesystem_mod
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.environment import assess_environment
from voscus.guarded_shell.errors import (
    DangerousEnvironmentError,
    DestructiveCommandError,
    ExecutableNotFoundError,
    ExecutableUntrustedError,
    InterpreterModeBlockedError,
    InvalidRequestError,
    PrivilegeDeniedError,
    UnsupportedShellBehaviorError,
)
from voscus.guarded_shell.executable import assess_executable, assess_privilege
from voscus.guarded_shell.fingerprint import (
    compute_assessment_fingerprint,
    compute_request_fingerprint,
)
from voscus.guarded_shell.git_boundary import reject_unsafe_git_invocation
from voscus.guarded_shell.models import (
    DriftCoverage,
    InterpreterMode,
    ShellActionRequest,
    ShellPreflightAssessment,
)
from voscus.guarded_shell.network import assess_network
from voscus.guarded_shell.stdin import assess_stdin

__all__ = ["assess"]

_BLOCKED_INTERPRETER_MODES = frozenset(
    {InterpreterMode.SHELL_COMMAND, InterpreterMode.INLINE_CODE,
     InterpreterMode.INTERACTIVE}
)
_INSPECTION_EXES = frozenset(
    {"git", "ls", "cat", "pwd", "whoami", "echo", "env", "printenv", "true",
     "hostname", "uname", "date", "which", "type"}
)
_BUILD_EXES = frozenset(
    {"make", "npm", "yarn", "pnpm", "cargo", "go", "pytest", "tox", "ruff",
     "black", "pylint", "mypy", "flake8", "gradle", "mvn", "dotnet"}
)


_EXE_SUFFIXES = (".exe", ".bat", ".cmd", ".com")


def _basename(executable: str) -> str:
    return os.path.basename(executable).lower()


def _norm_basename(executable: str) -> str:
    name = _basename(executable)
    for suffix in _EXE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _category(executable: str, arguments: tuple[str, ...]) -> str:
    name = _norm_basename(executable)
    lowered = {a.lower() for a in arguments}
    if name in _INSPECTION_EXES or {"--version", "version", "-v"} & lowered:
        return "inspection"
    if name in _BUILD_EXES:
        return "build"
    return "other"


def assess(  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    request: ShellActionRequest,
    actor: ActorIdentity,
    config: GuardedShellConfig,
    *,
    git_inspector: GitInspector | None = None,
) -> ShellPreflightAssessment:
    """Run structural checks and return the consolidated preflight assessment."""
    inspector = git_inspector or GitInspector()
    argv = tuple(request.argv())

    # --- argument facts + NUL rejection (S1) ---
    arg_assessment = arguments_mod.assess_arguments(argv)
    if arg_assessment.has_nul:
        raise UnsupportedShellBehaviorError(detail="argv contains a NUL byte")

    # --- interpreter mode (S8) ---
    exe_assessment = assess_executable(request.executable, request.arguments, config)
    mode = exe_assessment.interpreter_mode
    if mode is InterpreterMode.SHELL_COMMAND:
        raise UnsupportedShellBehaviorError(detail="shell-command mode is not permitted")
    if mode in _BLOCKED_INTERPRETER_MODES:
        raise InterpreterModeBlockedError(detail=f"interpreter mode {mode.value} blocked")

    # --- privilege (S3) ---
    privilege = assess_privilege(
        request.executable, request.arguments, request.requested_privilege
    )
    if privilege.escalation_requested:
        raise PrivilegeDeniedError(detail="privilege escalation requested")
    if privilege.running_as_root and not config.allow_root:
        raise PrivilegeDeniedError(detail="refusing to run while root/administrator")

    # --- destructive command ---
    if arguments_mod.is_destructive_command(_basename(request.executable), request.arguments):
        raise DestructiveCommandError()

    # --- executable resolution + trust (S2) ---
    if exe_assessment.resolved_path is None:
        raise ExecutableNotFoundError()
    if config.require_allowlisted and not exe_assessment.trusted:
        raise ExecutableUntrustedError()

    # Git execution is owned exclusively by GuardedGit. This invariant is
    # structural and therefore cannot be weakened by policy or an approval.
    reject_unsafe_git_invocation(
        exe_assessment.resolved_path,
        request.arguments,
        executable_sha256=exe_assessment.sha256,
        max_hash_bytes=config.max_hash_bytes,
    )

    # --- working directory + declared paths (D5) ---
    workdir_rel, workdir_git_tracked = filesystem_mod.assess_working_directory(
        request.working_directory, config, inspector
    )
    declared_facts = filesystem_mod.assess_declared_paths(
        request.declared_paths, config, inspector
    )

    # --- environment (S7) ---
    env_assessment, blocked_env = assess_environment(request.environment, config)
    if blocked_env:
        raise DangerousEnvironmentError(
            detail=f"blocked environment variables: {','.join(blocked_env)}"
        )

    # --- stdin (S11) + timeout bounds ---
    stdin_binding = assess_stdin(request.stdin_policy, config)
    timeout = request.timeout_seconds or config.default_timeout_seconds
    if timeout > config.max_timeout_seconds:
        raise InvalidRequestError(detail="timeout exceeds the configured maximum")

    network = assess_network(request.declared_network)

    # --- derive risk facts ---
    sensitive = any(f.sensitive for f in declared_facts)
    git_sensitive = workdir_git_tracked or any(f.git_tracked for f in declared_facts)
    filesystem_mutation = bool(declared_facts)
    secrets_present = bool(
        arg_assessment.secret_indexes
        or env_assessment.secret_names
        or request.stdin_policy.secret
    )
    category = _category(request.executable, request.arguments)
    is_interpreter_exec = mode in (InterpreterMode.SCRIPT_FILE, InterpreterMode.MODULE)
    destructive = (
        network.required or filesystem_mutation or sensitive or git_sensitive
        or is_interpreter_exec or not exe_assessment.trusted
    )
    action_type = _derive_action_type(
        trusted=exe_assessment.trusted, category=category, destructive=destructive
    )
    execution_scope = "repository" if git_sensitive else "local"

    request_fp = compute_request_fingerprint(
        request,
        resolved_executable=exe_assessment.resolved_path,
        redacted_argv=arg_assessment.redacted_argv,
        env_digest=env_assessment.env_digest,
        secret_bindings=dict(env_assessment.secret_bindings),
        stdin_binding=stdin_binding,
    )
    assessment_fp = compute_assessment_fingerprint(
        {
            "executable": exe_assessment.to_dict(),
            "workdir_relative": workdir_rel,
            "workdir_git_tracked": workdir_git_tracked,
            "declared_paths": [f.to_dict() for f in declared_facts],
            "privilege": privilege.to_dict(),
            "network": network.to_dict(),
            "interpreter_mode": mode.value,
            "sensitive": sensitive,
            "git_sensitive": git_sensitive,
            "filesystem_mutation": filesystem_mutation,
        }
    )

    warnings, risk_factors = _collect_notes(
        exe_assessment, network, sensitive, git_sensitive, secrets_present
    )
    return ShellPreflightAssessment(
        request=request, actor=actor, executable=exe_assessment,
        arguments=arg_assessment, environment=env_assessment, network=network,
        privilege=privilege, working_dir_relative=workdir_rel,
        working_dir_git_tracked=workdir_git_tracked,
        declared_path_facts=declared_facts, sensitive=sensitive,
        destructive=destructive, filesystem_mutation=filesystem_mutation,
        git_sensitive=git_sensitive, secrets_present=secrets_present,
        interpreter_mode=mode, category=category, action_type=action_type,
        execution_scope=execution_scope, request_fingerprint=request_fp,
        assessment_fingerprint=assessment_fp, stdin_binding=stdin_binding,
        drift_coverage_plan=DriftCoverage.TRACKED_PLUS_MANIFEST,
        warnings=warnings, risk_factors=risk_factors,
    )


def _derive_action_type(*, trusted: bool, category: str, destructive: bool) -> str:
    if destructive:
        return "data_mutate"
    if trusted and category == "inspection":
        return "data_access"
    if trusted and category == "build":
        return "code_write"
    return "data_mutate"


def _collect_notes(exe_assessment, network, sensitive, git_sensitive, secrets_present):
    warnings: list[str] = []
    factors: list[str] = []
    if not exe_assessment.trusted:
        warnings.append("executable is not allowlisted")
        factors.append("untrusted_executable")
    if network.required:
        factors.append("network")
    if sensitive:
        factors.append("sensitive_path")
    if git_sensitive:
        factors.append("git_sensitive")
    if secrets_present:
        factors.append("secrets_present")
    if exe_assessment.interpreter_mode.value in ("script_file", "module"):
        factors.append(f"interpreter_{exe_assessment.interpreter_mode.value}")
    return tuple(warnings), tuple(factors)
