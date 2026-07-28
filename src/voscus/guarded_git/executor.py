"""Guarded git executor — the git-specific bounded-subprocess lifecycle (D7).

claim capability -> TOCTOU revalidate (re-run preflight; both fingerprints must
match; a push re-reads the remote, a commit re-writes the staged tree) -> capture
pre-state -> audit started -> run the fixed trusted git binary (shell=False,
timeout, bounded output, no credential prompts, controlled empty hooks) -> verify
the result (commit tree+parent / push remote tip) -> audit executed|failed.

Capability lifecycle is **consume-after-claim** (R3): after a successful claim the
capability is consumed on every path — a stale revalidation, a git failure, a
verification failure, or a post-launch audit failure — so an uncertain or partial
operation can never be replayed.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess  # nosec B404 - fixed argv, never shell=True
import tempfile
from typing import Any

from voscus.capabilities import ActorIdentity
from voscus.db.store import append_audit_event
from voscus.guarded_git import preflight
from voscus.guarded_git.authorization import CapabilityRegistry, GitExecutionCapability
from voscus.guarded_git.config import GuardedGitConfig, canonicalize_ref
from voscus.guarded_git.errors import (
    AuthorizationMismatchError,
    ExecutionFailedError,
    GitProcessError,
    PreflightStaleError,
)
from voscus.guarded_git.models import (
    GitCommitRequest,
    GitExecutionResult,
    GitOperation,
    GitPreflightAssessment,
    GitPublicOutcome,
    GitPushRequest,
)
from voscus.guarded_git.repository import GitRepositoryInspector

__all__ = ["GitExecutor"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


class GitExecutor:
    """Executes one guarded git operation with revalidation + verification."""

    def __init__(self, config: GuardedGitConfig, registry: CapabilityRegistry) -> None:
        self._config = config
        self._registry = registry

    def execute(  # pylint: disable=too-many-arguments
        self,
        request: GitCommitRequest | GitPushRequest,
        capability: GitExecutionCapability,
        *,
        actor: ActorIdentity,
        conn: sqlite3.Connection,
        inspector: GitRepositoryInspector,
    ) -> GitExecutionResult:
        """Claim, revalidate, run, verify, and audit one git operation."""
        self._registry.claim(capability)
        try:
            fresh = self._revalidate(request, actor, capability, inspector)
        except Exception as exc:  # revalidation failed → nothing ran
            self._registry.consume(capability)  # invalidated (R3)
            self._audit(conn, capability, actor, "guarded_git_failed",
                        {"stage": "revalidation", "failure_code": _code(exc)})
            raise
        repo_root = fresh.repository_root
        pre = self._capture_pre_state(inspector, repo_root, fresh)

        self._audit(conn, capability, actor, "guarded_git_execution_started",
                    {"stage": "execution_started", **_op_metadata(fresh)})
        try:
            completed = self._run_git(request, fresh, repo_root)
        except (GitProcessError, OSError) as exc:  # never launched / OS failure
            self._registry.consume(capability)  # failed (R3)
            self._audit(conn, capability, actor, "guarded_git_failed",
                        {"stage": "spawn", "failure_code": _code(exc)})
            raise ExecutionFailedError(detail=type(exc).__name__) from exc

        if completed.returncode != 0:
            self._registry.consume(capability)  # failed (R3)
            self._audit(conn, capability, actor, "guarded_git_failed",
                        {"stage": "process", "exit_code": completed.returncode})
            return self._result(fresh, capability, GitPublicOutcome.FAILED,
                                head_after=pre.get("head_before"), exit_code=completed.returncode)

        try:
            head_after = self._verify(fresh, pre, inspector, repo_root)
        except Exception as exc:  # exit 0 but result != approved → integrity failure
            self._registry.consume(capability)  # failed (R3)
            self._audit(conn, capability, actor, "guarded_git_failed",
                        {"stage": "verification", "failure_code": _code(exc)})
            raise ExecutionFailedError(detail="post-execution verification failed") from exc

        self._registry.consume(capability)  # consumed on success (R3)
        self._audit(conn, capability, actor, "guarded_git_executed",
                    {"stage": "executed", "head_after": head_after, **_op_metadata(fresh)})
        return self._result(fresh, capability, GitPublicOutcome.SUCCEEDED,
                            head_after=head_after, exit_code=0)

    # --- revalidation (TOCTOU) -------------------------------------------------
    def _revalidate(
        self, request: Any, actor: ActorIdentity,
        capability: GitExecutionCapability, inspector: GitRepositoryInspector,
    ) -> GitPreflightAssessment:
        try:
            fresh = preflight.assess(request, actor, self._config, inspector=inspector)
        except Exception as exc:  # a structural condition changed (e.g. lease/tree)
            raise PreflightStaleError(detail=type(exc).__name__) from exc
        if fresh.request_fingerprint != capability.request_fingerprint:
            raise AuthorizationMismatchError(detail="request fingerprint mismatch")
        if fresh.assessment_fingerprint != capability.assessment_fingerprint:
            raise PreflightStaleError(detail="assessment fingerprint changed")
        return fresh

    # --- pre/post state --------------------------------------------------------
    def _capture_pre_state(
        self, inspector: GitRepositoryInspector, repo_root: str,
        fresh: GitPreflightAssessment,
    ) -> dict[str, Any]:
        if fresh.operation is GitOperation.COMMIT:
            assert fresh.commit is not None
            head_before = fresh.commit.head_before
            parents: tuple[str, ...] = ()
            if head_before is not None:
                parents, _unknown = inspector.commit_parents(repo_root, head_before)
            return {
                "head_before": head_before,
                "head_parents": parents,
                "approved_tree": fresh.commit.staged_tree_oid,
                "amend": fresh.commit.amend,
                "branch": fresh.commit.branch,
            }
        assert fresh.push is not None
        update = fresh.push.update
        return {
            "head_before": None,
            "source_oid": update.source_oid,
            "approved_remote_oid": update.approved_remote_oid,
            "destination_ref": update.destination_ref,
            "remote": fresh.push.remote,
        }

    def _verify(
        self, fresh: GitPreflightAssessment, pre: dict[str, Any],
        inspector: GitRepositoryInspector, repo_root: str,
    ) -> str | None:
        if fresh.operation is GitOperation.COMMIT:
            return self._verify_commit(pre, inspector, repo_root)
        self._verify_push(pre, inspector, repo_root)
        return None

    def _verify_commit(
        self, pre: dict[str, Any], inspector: GitRepositoryInspector, repo_root: str
    ) -> str:
        new_head, unknown = inspector.resolve_commit(repo_root, "HEAD")
        if unknown or new_head is None:
            raise ExecutionFailedError(detail="HEAD unresolved after commit")
        if new_head == pre["head_before"]:
            raise ExecutionFailedError(detail="HEAD did not advance")
        new_tree, tree_unknown = inspector.head_tree(repo_root)
        if tree_unknown or new_tree != pre["approved_tree"]:
            raise ExecutionFailedError(detail="committed tree does not match approval")
        parents, parents_unknown = inspector.commit_parents(repo_root, new_head)
        if parents_unknown:
            raise ExecutionFailedError(detail="commit parents unverifiable")
        expected = pre["head_parents"] if pre["amend"] else (
            () if pre["head_before"] is None else (pre["head_before"],)
        )
        if tuple(parents) != tuple(expected):
            raise ExecutionFailedError(detail="commit parent relationship does not match approval")
        return new_head

    def _verify_push(
        self, pre: dict[str, Any], inspector: GitRepositoryInspector, repo_root: str
    ) -> None:
        observed, unknown = inspector.ls_remote_oid(
            repo_root, pre["remote"], pre["destination_ref"]
        )
        # git reported success (exit 0); only a *verified* mismatch is an integrity
        # failure. An unverifiable post-read cannot retract a completed push.
        if not unknown and observed is not None and observed != pre["source_oid"]:
            raise ExecutionFailedError(detail="remote ref did not advance to the pushed commit")

    # --- git invocation --------------------------------------------------------
    def _run_git(
        self, request: Any, fresh: GitPreflightAssessment, repo_root: str
    ) -> subprocess.CompletedProcess[str]:
        argv = self._build_argv(request, fresh)
        hooks_dir = tempfile.mkdtemp(prefix="voscus-git-hooks-")
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env.pop("GIT_ASKPASS", None)
        env.pop("SSH_ASKPASS", None)
        env.setdefault("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
        try:
            return subprocess.run(  # nosec B603 - fixed argv, no shell, controlled hooks
                [self._config.git_executable, "-c", f"core.hooksPath={hooks_dir}", *argv],
                cwd=repo_root, capture_output=True, stdin=subprocess.DEVNULL, text=True,
                timeout=self._config.command_timeout_seconds, check=False, env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitProcessError(detail="git command timed out") from exc
        finally:
            shutil.rmtree(hooks_dir, ignore_errors=True)

    def _build_argv(self, request: Any, fresh: GitPreflightAssessment) -> list[str]:
        if fresh.operation is GitOperation.COMMIT:
            assert isinstance(request, GitCommitRequest)
            argv = ["commit", "-m", request.message]
            if request.amend:
                argv.append("--amend")
            return argv
        assert isinstance(request, GitPushRequest)
        return self._build_push_argv(request)

    def _build_push_argv(self, request: GitPushRequest) -> list[str]:
        update = request.updates[0]
        destination = canonicalize_ref(update.destination_ref)
        argv = ["push"]
        if request.set_upstream:
            argv.append("--set-upstream")
        if request.force_with_lease:
            if update.caller_expected_remote_oid is not None:
                argv.append(
                    f"--force-with-lease={destination}:{update.caller_expected_remote_oid}"
                )
            else:
                argv.append(f"--force-with-lease={destination}")
        elif request.force:
            argv.append("--force")
        argv.extend([request.remote, f"{update.source_ref}:{destination}"])
        return argv

    # --- result + audit --------------------------------------------------------
    def _result(  # pylint: disable=too-many-arguments
        self, fresh: GitPreflightAssessment, capability: GitExecutionCapability,
        outcome: GitPublicOutcome, *, head_after: str | None, exit_code: int | None,
    ) -> GitExecutionResult:
        branch, remote, destination = _identity(fresh)
        head_before = fresh.commit.head_before if fresh.commit else None
        return GitExecutionResult(
            operation=fresh.operation, decision=capability.decision,
            warnings=tuple(capability.warnings), public_outcome=outcome,
            head_before=head_before, head_after=head_after, branch=branch,
            remote=remote, destination_ref=destination, exit_code=exit_code,
            summary=f"git {fresh.operation.value} {outcome.value}",
            capability_id=capability.capability_id, operation_id=capability.operation_id,
        )

    def _audit(  # pylint: disable=too-many-arguments
        self, conn: sqlite3.Connection, capability: GitExecutionCapability,
        actor: ActorIdentity, event_type: str, extra: dict[str, Any],
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "capability_id": capability.capability_id,
            "operation_id": capability.operation_id,
            "action_id": capability.action_id,
            "decision_id": capability.decision_id,
            "decision": capability.decision,
            **extra,
        }
        append_audit_event(
            conn, event_type=event_type, actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id, action_id=None, decision=capability.decision,
            metadata=metadata,
        )
        conn.commit()


def _identity(fresh: GitPreflightAssessment) -> tuple[str | None, str | None, str | None]:
    if fresh.commit is not None:
        return fresh.commit.branch, None, None
    assert fresh.push is not None
    return None, fresh.push.remote, fresh.push.update.destination_ref


def _op_metadata(fresh: GitPreflightAssessment) -> dict[str, Any]:
    branch, remote, destination = _identity(fresh)
    return {
        "operation": fresh.operation.value,
        "branch": branch, "remote": remote, "destination_ref": destination,
    }


def _code(exc: Exception) -> str:
    return getattr(exc, "code", type(exc).__name__)
