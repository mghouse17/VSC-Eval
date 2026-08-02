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
import hashlib
import shutil
import sqlite3
import subprocess  # nosec B404 - fixed argv, never shell=True
import tempfile
from typing import Any, Callable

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
    GitStageRequest,
)
from voscus.guarded_git.repository import GitRepositoryInspector
from voscus.guarded_git.transport_security import safe_git_environment

__all__ = ["GitExecutor"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


class GitExecutor:
    """Executes one guarded git operation with revalidation + verification."""

    def __init__(
        self, config: GuardedGitConfig, registry: CapabilityRegistry, *,
        active_policy_digest: Callable[[], str],
    ) -> None:
        self._config = config
        self._registry = registry
        self._active_policy_digest = active_policy_digest

    def execute(  # pylint: disable=too-many-arguments
        self,
        request: GitStageRequest | GitCommitRequest | GitPushRequest,
        capability: GitExecutionCapability,
        *,
        actor: ActorIdentity,
        conn: sqlite3.Connection,
        inspector: GitRepositoryInspector,
    ) -> GitExecutionResult:
        """Claim, revalidate, run, verify, and audit one git operation."""
        self._registry.claim(capability)
        try:
            if self._active_policy_digest() != capability.policy_digest:
                raise AuthorizationMismatchError(detail="active policy digest changed")
            fresh = self._revalidate(request, actor, capability, inspector)
        except Exception as exc:  # revalidation failed → nothing ran
            self._registry.consume(capability)  # invalidated (R3)
            self._audit(conn, capability, actor, "guarded_git_failed",
                        {"stage": "revalidation", "failure_code": _code(exc)})
            raise
        repo_root = fresh.repository_root
        pre = self._capture_pre_state(fresh)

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
        self, fresh: GitPreflightAssessment,
    ) -> dict[str, Any]:
        if fresh.operation is GitOperation.STAGE:
            assert fresh.stage is not None
            return {"head_before": None, "index_sha256": fresh.stage.index_sha256,
                    "files": fresh.stage.files}
        if fresh.operation is GitOperation.COMMIT:
            assert fresh.commit is not None
            head_before = fresh.commit.head_before
            return {
                "head_before": head_before,
                "head_parents": fresh.commit.parent_oids,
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
            "remote_url": fresh.push.remote_url,
        }

    def _verify(
        self, fresh: GitPreflightAssessment, pre: dict[str, Any],
        inspector: GitRepositoryInspector, repo_root: str,
    ) -> str | None:
        if fresh.operation is GitOperation.STAGE:
            assert fresh.stage is not None
            env = self._execution_environment()
            for path, expected_digest, _mode in fresh.stage.files:
                staged = self._run_binary_process(
                    ["show", f":{path}"], repo_root, env=env,
                )
                if (staged.returncode != 0
                        or hashlib.sha256(staged.stdout).hexdigest() != expected_digest):
                    raise ExecutionFailedError(detail="staged bytes do not match approval")
            return None
        if fresh.operation is GitOperation.COMMIT:
            return self._verify_commit(pre, inspector, repo_root)
        self._verify_push(pre, inspector, repo_root)
        return str(pre["source_oid"])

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
            repo_root, pre["remote_url"], pre["destination_ref"]
        )
        # git reported success (exit 0); only a *verified* mismatch is an integrity
        # failure. An unverifiable post-read cannot retract a completed push.
        if not unknown and observed is not None and observed != pre["source_oid"]:
            raise ExecutionFailedError(detail="remote ref did not advance to the pushed commit")

    # --- git invocation --------------------------------------------------------
    def _run_git(
        self, request: Any, fresh: GitPreflightAssessment, repo_root: str
    ) -> subprocess.CompletedProcess[str]:
        if fresh.operation is GitOperation.STAGE:
            assert isinstance(request, GitStageRequest) and fresh.stage is not None
            return self._run_frozen_stage(fresh, repo_root)
        if fresh.operation is GitOperation.COMMIT:
            assert isinstance(request, GitCommitRequest) and fresh.commit is not None
            return self._run_frozen_commit(request, fresh, repo_root)
        argv = self._build_argv(request, fresh)
        hooks_dir = tempfile.mkdtemp(prefix="voscus-git-hooks-")
        env = self._execution_environment()
        try:
            return subprocess.run(  # nosec B603 - fixed argv, no shell, controlled hooks
                [self._config.git_executable,
                 "-c", f"core.hooksPath={hooks_dir}",
                 "-c", "credential.helper=", "-c", "http.proxy=",
                 "-c", "http.followRedirects=false", "-c", "http.sslVerify=true",
                 "-c", "commit.gpgSign=false", *argv],
                cwd=repo_root, capture_output=True, stdin=subprocess.DEVNULL, text=True,
                timeout=self._config.command_timeout_seconds, check=False, env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitProcessError(detail="git command timed out") from exc
        finally:
            shutil.rmtree(hooks_dir, ignore_errors=True)

    def _run_frozen_stage(  # pylint: disable=too-many-locals
        self, fresh: GitPreflightAssessment, repo_root: str,
    ) -> subprocess.CompletedProcess[str]:
        """Build a replacement index under Git's lock from exact approved bytes."""
        assert fresh.stage is not None
        git_dir = os.path.join(repo_root, ".git")
        index_path = os.path.join(git_dir, "index")
        lock_path = index_path + ".lock"
        try:
            descriptor = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            return subprocess.CompletedProcess(["guarded-stage"], 1, "", "")
        os.close(descriptor)
        try:
            if os.path.exists(index_path):
                shutil.copyfile(index_path, lock_path)
            env = self._execution_environment()
            env["GIT_INDEX_FILE"] = lock_path
            for path, expected_digest, mode in fresh.stage.files:
                target = os.path.join(repo_root, *path.split("/"))
                with open(target, "rb") as handle:
                    content = handle.read()
                if hashlib.sha256(content).hexdigest() != expected_digest:
                    raise PreflightStaleError(detail="staged file bytes changed")
                hashed = subprocess.run(  # nosec B603 - fixed executable/argv
                    [self._config.git_executable, "hash-object", "-w", "--stdin"],
                    cwd=repo_root, input=content, capture_output=True,
                    timeout=self._config.command_timeout_seconds, check=False, env=env,
                )
                if hashed.returncode != 0:
                    return subprocess.CompletedProcess(["hash-object"], hashed.returncode, "", "")
                blob_oid = hashed.stdout.decode("ascii").strip()
                updated = self._run_process(
                    ["update-index", "--add", "--cacheinfo", mode, blob_oid, path],
                    repo_root, env=env,
                )
                if updated.returncode != 0:
                    return updated
            if os.path.exists(index_path):
                with open(index_path, "rb") as index_file:
                    current = index_file.read()
            else:
                current = b""
            if hashlib.sha256(current).hexdigest() != fresh.stage.index_sha256:
                raise PreflightStaleError(detail="repository index changed")
            os.replace(lock_path, index_path)
            return subprocess.CompletedProcess(["guarded-stage"], 0, "", "")
        finally:
            if os.path.exists(lock_path):
                os.unlink(lock_path)

    def _run_frozen_commit(  # pylint: disable=too-many-locals
        self, request: GitCommitRequest, fresh: GitPreflightAssessment, repo_root: str
    ) -> subprocess.CompletedProcess[str]:
        """Commit exactly the approved tree, then CAS the approved branch ref."""
        assert fresh.commit is not None
        with tempfile.TemporaryDirectory(prefix="voscus-git-index-") as temp_dir:
            index_path = os.path.join(temp_dir, "index")
            env = self._execution_environment()
            env["GIT_INDEX_FILE"] = index_path
            prepared = self._run_process(
                ["read-tree", fresh.commit.staged_tree_oid], repo_root, env=env
            )
            if prepared.returncode != 0:
                return prepared
            frozen = self._run_process(["write-tree"], repo_root, env=env)
            if frozen.returncode != 0:
                return frozen
            frozen_tree = frozen.stdout.strip()
            if frozen_tree != fresh.commit.staged_tree_oid:
                raise PreflightStaleError(detail="frozen index tree does not match approval")

            parents = (
                fresh.commit.parent_oids
                if request.amend
                else (() if fresh.commit.head_before is None
                      else (fresh.commit.head_before,))
            )
            commit_args = ["commit-tree", frozen_tree]
            for parent in parents:
                commit_args.extend(("-p", parent))
            created = self._run_process(
                commit_args, repo_root, env=env, input_text=request.message
            )
            if created.returncode != 0:
                return created
            new_oid = created.stdout.strip()
            if not new_oid:
                return subprocess.CompletedProcess(commit_args, 1, "", "")

            branch_ref = canonicalize_ref(fresh.commit.branch)
            expected = fresh.commit.head_before or ("0" * len(new_oid))
            updated = self._run_process(
                ["update-ref", branch_ref, new_oid, expected], repo_root, env=env
            )
            if updated.returncode != 0:
                return updated
            return subprocess.CompletedProcess(
                args=["guarded-commit", branch_ref], returncode=0,
                stdout=new_oid, stderr="",
            )

    def _execution_environment(self) -> dict[str, str]:
        env = safe_git_environment(
            https_token_file=self._config.https_token_file,
            askpass_executable=self._config.askpass_executable,
        )
        allowed_protocols = set(self._config.remote_protocols)
        if self._config.allow_local_remotes:
            allowed_protocols.add("file")
        env["GIT_ALLOW_PROTOCOL"] = ":".join(sorted(allowed_protocols))
        env.update({
            "GIT_AUTHOR_NAME": self._config.author_name,
            "GIT_AUTHOR_EMAIL": self._config.author_email,
            "GIT_COMMITTER_NAME": self._config.author_name,
            "GIT_COMMITTER_EMAIL": self._config.author_email,
        })
        return env

    def _run_process(
        self, argv: list[str], repo_root: str, *, env: dict[str, str],
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(  # nosec B603 - fixed executable + structured argv
                [self._config.git_executable,
                 "-c", "credential.helper=", "-c", "http.proxy=",
                 "-c", "http.followRedirects=false", "-c", "http.sslVerify=true",
                 "-c", "commit.gpgSign=false", "-c", "i18n.commitEncoding=UTF-8",
                *argv],
                cwd=repo_root, capture_output=True,
                stdin=None if input_text is not None else subprocess.DEVNULL,
                input=input_text, text=True,
                timeout=self._config.command_timeout_seconds, check=False, env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitProcessError(detail="git command timed out") from exc

    def _run_binary_process(
        self, argv: list[str], repo_root: str, *, env: dict[str, str],
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(  # nosec B603 - fixed executable + structured argv
                [self._config.git_executable, *argv], cwd=repo_root,
                capture_output=True, stdin=subprocess.DEVNULL,
                timeout=self._config.command_timeout_seconds, check=False, env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitProcessError(detail="git command timed out") from exc

    def _build_argv(
        self, request: Any, fresh: GitPreflightAssessment,
    ) -> list[str]:
        assert isinstance(request, GitPushRequest)
        assert fresh.push is not None
        return self._build_push_argv(request, fresh)

    def _build_push_argv(
        self, request: GitPushRequest, fresh: GitPreflightAssessment,
    ) -> list[str]:
        """Build a push from authorized immutable values, never mutable refs/config."""
        assert fresh.push is not None
        update = request.updates[0]
        approved_update = fresh.push.update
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
        argv.extend([
            fresh.push.remote_url,
            f"{approved_update.source_oid}:{destination}",
        ])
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
            actor_id=actor.actor_id, action_id=capability.action_id,
            decision_id=capability.decision_id, decision=capability.decision,
            metadata=metadata,
        )
        conn.commit()


def _identity(fresh: GitPreflightAssessment) -> tuple[str | None, str | None, str | None]:
    if fresh.stage is not None:
        return fresh.stage.branch, None, None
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
