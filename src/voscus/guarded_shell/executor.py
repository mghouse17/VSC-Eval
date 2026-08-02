"""The sole guarded shell executor (D8, D9, D10).

Only this module spawns processes, and only after: claiming the single-use
capability, re-running preflight and confirming both fingerprints (re-resolving +
rehashing the executable), and committing a rich ``guarded_shell_execution_started``
audit event BEFORE the spawn. Output is drained deadlock-safe with bounds; the
process tree is terminated + verified on timeout; filesystem drift is observed
within bounded coverage.

Shell effects are IRREVERSIBLE — there is no rollback. The fine-grained internal
``ShellExecutionState`` supports reconciliation; a terminal-audit failure is
recorded (the started-audit-before-spawn guarantees no silent unaudited run).
"""

from __future__ import annotations

import logging
import os
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from voscus.db.store import append_audit_event
from voscus.guarded_shell import drift as drift_mod
from voscus.guarded_shell import preflight
from voscus.guarded_shell.authorization import CapabilityRegistry, ShellExecutionCapability
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.environment import build_child_environment
from voscus.guarded_shell.errors import (
    AuthorizationMismatchError,
    ExecutionFailedError,
    PreflightStaleError,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.capabilities import ActorIdentity
from voscus.guarded_shell.models import (
    ShellActionRequest,
    ShellExecutionResult,
    ShellExecutionState,
    ShellPreflightAssessment,
    ShellPublicOutcome,
    TerminationStatus,
)
from voscus.guarded_shell.process_control import ProcessController
from voscus.guarded_shell.redaction import redact_output

__all__ = ["ShellExecutor"]

_log = logging.getLogger(__name__)
_ACTOR_TYPES = {"agent", "human", "system", "admin"}


class ShellExecutor:
    """Executes an authorized shell command with revalidation, bounds, and audit."""

    def __init__(
        self,
        config: GuardedShellConfig,
        registry: CapabilityRegistry,
        *,
        active_policy_digest: Callable[[], str],
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._registry = registry
        self._active_policy_digest = active_policy_digest
        self._clock = clock or (lambda: datetime.now(UTC))
        self._controller = ProcessController(config)

    def execute(  # pylint: disable=too-many-arguments
        self,
        request: ShellActionRequest,
        capability: ShellExecutionCapability,
        *,
        actor: ActorIdentity,
        conn: sqlite3.Connection,
        git_inspector: GitInspector,
    ) -> ShellExecutionResult:
        """Claim, revalidate, spawn (bounded/contained), and audit one command."""
        self._registry.claim(capability)
        try:
            if self._active_policy_digest() != capability.policy_digest:
                raise AuthorizationMismatchError(detail="active policy digest changed")
            fresh = self._revalidate(request, actor, capability, git_inspector)
        except Exception as exc:
            self._registry.release(capability)  # nothing spawned
            self._audit_prestart_failure(conn, capability, actor, exc)
            raise

        try:
            self._audit(
                conn, capability, fresh,
                event_type="guarded_shell_execution_started",
                actor=actor, extra={"stage": "execution_started"},
            )
            conn.commit()
        except sqlite3.Error as exc:
            # Started-audit failed: do NOT spawn; the capability is retry-safe.
            self._registry.release(capability)
            raise ExecutionFailedError(detail="execution_started audit failed") from exc

        # From here the capability is spent regardless of outcome (a spawn may run).
        self._registry.consume(capability)
        return self._spawn_and_audit(request, capability, fresh, actor, conn)

    def _revalidate(
        self,
        request: ShellActionRequest,
        actor: ActorIdentity,
        capability: ShellExecutionCapability,
        git_inspector: GitInspector,
    ) -> ShellPreflightAssessment:
        try:
            fresh = preflight.assess(
                request, actor, self._config, git_inspector=git_inspector
            )
        except Exception as exc:  # structural condition changed since preflight
            raise PreflightStaleError(detail=type(exc).__name__) from exc
        if fresh.request_fingerprint != capability.request_fingerprint:
            raise AuthorizationMismatchError(detail="request fingerprint mismatch")
        if fresh.assessment_fingerprint != capability.assessment_fingerprint:
            raise PreflightStaleError(detail="assessment fingerprint changed")
        return fresh

    def _spawn_and_audit(  # pylint: disable=too-many-locals,too-many-arguments
        self,
        request: ShellActionRequest,
        capability: ShellExecutionCapability,
        fresh: ShellPreflightAssessment,
        actor: ActorIdentity,
        conn: sqlite3.Connection,
    ) -> ShellExecutionResult:
        workdir_abs = self._abs(request.working_directory)
        declared_abs = tuple(self._abs(p) for p in request.declared_paths)
        env = build_child_environment(request.environment, self._config)
        stdin_bytes = request.stdin_policy.content_bytes()
        timeout = float(request.timeout_seconds or self._config.default_timeout_seconds)

        before = drift_mod.capture(self._config, workdir_abs, declared_abs)
        run = self._controller.run(
            request.argv(), cwd=workdir_abs, env=env,
            stdin_bytes=stdin_bytes, timeout_seconds=timeout,
        )
        after = drift_mod.capture(self._config, workdir_abs, declared_abs)
        drift = drift_mod.diff(before, after)

        state = self._classify_state(run)
        result = self._build_result(capability, fresh, run, drift, state)
        event = (
            "guarded_shell_executed"
            if state is ShellExecutionState.PROCESS_EXITED_SUCCESS
            else "guarded_shell_failed"
        )
        try:
            self._audit(
                conn, capability, fresh, event_type=event, actor=actor,
                extra={"stage": "executed", "result": result.to_dict()},
            )
            conn.commit()
        except sqlite3.Error:
            # The command already ran; the terminal audit could not be committed.
            self._reconcile_log(capability, ShellExecutionState.TERMINAL_AUDIT_FAILED)
            return self._with_state(result, ShellExecutionState.TERMINAL_AUDIT_FAILED)
        if drift.drift_detected:
            _log.warning(
                "voscus.guarded_shell.drift",
                extra={"operation_id": capability.operation_id,
                       "coverage": drift.drift_coverage.value},
            )
        return result

    def _classify_state(self, run) -> ShellExecutionState:
        if run.spawn_failed:
            return ShellExecutionState.SPAWN_FAILED
        if run.timed_out:
            if run.termination_status in (
                TerminationStatus.UNKNOWN, TerminationStatus.BEST_EFFORT
            ):
                return ShellExecutionState.TERMINATION_UNVERIFIED
            return ShellExecutionState.TIMED_OUT
        if run.exit_code == 0:
            return ShellExecutionState.PROCESS_EXITED_SUCCESS
        return ShellExecutionState.PROCESS_EXITED_FAILURE

    def _build_result(  # pylint: disable=too-many-arguments
        self, capability, fresh, run, drift, state: ShellExecutionState,
    ) -> ShellExecutionResult:
        public = {
            ShellExecutionState.PROCESS_EXITED_SUCCESS: ShellPublicOutcome.SUCCEEDED,
            ShellExecutionState.PROCESS_EXITED_FAILURE: ShellPublicOutcome.FAILED,
            ShellExecutionState.SPAWN_FAILED: ShellPublicOutcome.FAILED,
            ShellExecutionState.TIMED_OUT: ShellPublicOutcome.TIMED_OUT,
            ShellExecutionState.TERMINATION_UNVERIFIED: ShellPublicOutcome.TIMED_OUT,
        }.get(state, ShellPublicOutcome.FAILED)
        return ShellExecutionResult(
            operation_id=capability.operation_id,
            decision=capability.decision,
            warnings=capability.warnings,
            executable=fresh.executable.resolved_path or fresh.request.executable,
            public_outcome=public,
            exit_code=run.exit_code,
            duration_seconds=run.duration_seconds,
            timed_out=run.timed_out,
            termination_status=run.termination_status,
            stdout_summary=redact_output(run.stdout.decode("utf-8", "replace")),
            stderr_summary=redact_output(run.stderr.decode("utf-8", "replace")),
            stdout_sha256=run.stdout_sha256,
            stderr_sha256=run.stderr_sha256,
            captured_bytes=len(run.stdout) + len(run.stderr),
            observed_bytes=run.stdout_observed + run.stderr_observed,
            line_count=run.line_count,
            truncated=run.truncated,
            filesystem_drift=drift,
            network_summary=fresh.network.to_dict(),
            audit_outcome=state,
        )

    def _abs(self, path: str) -> str:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = self._config.workspace_root / candidate
        return os.path.normpath(str(candidate))

    # --- audit ---
    def _audit(  # pylint: disable=too-many-arguments
        self, conn, capability, fresh, *, event_type, actor, extra,
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "capability": capability.audit_summary(),
            **fresh.to_audit_metadata(),
            **extra,
        }
        append_audit_event(
            conn, event_type=event_type,
            actor_type=actor.actor_type if actor.actor_type in _ACTOR_TYPES else "system",
            actor_id=actor.actor_id,
            action_id=capability.action_id, decision_id=capability.decision_id,
            decision=capability.decision, metadata=metadata,
        )

    def _audit_prestart_failure(self, conn, capability, actor, exc) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "capability": capability.audit_summary(),
            "stage": "failed",
            "failure_code": getattr(exc, "code", "execution_failed"),
        }
        try:
            append_audit_event(
                conn, event_type="guarded_shell_failed",
                actor_type=(
                    actor.actor_type if actor.actor_type in _ACTOR_TYPES else "system"
                ),
                actor_id=actor.actor_id,
                action_id=capability.action_id, decision_id=capability.decision_id,
                decision=capability.decision, metadata=metadata,
            )
            conn.commit()
        except sqlite3.Error:
            pass

    def _reconcile_log(self, capability, state: ShellExecutionState) -> None:
        _log.error(
            "voscus.guarded_shell.reconcile",
            extra={"capability_id": capability.capability_id,
                   "operation_id": capability.operation_id, "state": state.value},
        )

    @staticmethod
    def _with_state(
        result: ShellExecutionResult, state: ShellExecutionState
    ) -> ShellExecutionResult:
        return replace(result, audit_outcome=state)
