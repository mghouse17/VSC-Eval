"""The sole guarded filesystem executor (D10, D11, D12; R31-R34).

Only this module mutates the filesystem, and only after: (1) atomically claiming
the single-use capability, (2) re-running preflight and confirming both
fingerprints still match, and (3) committing a ``guarded_fs_execution_started``
audit event. Mutations use atomic, symlink-safe, no-overwrite-through-a-race
primitives; destructive operations first capture a backup/quarantine under the
exclusively-created, non-symlink ``.voscus`` state directory.

The filesystem mutation and the audit insert are an honest dual write, not one
transaction. An **operation-aware progress journal** records exactly what changed
so failures classify precisely and recover deterministically: a failure before
any target change releases the capability; a partial/complete mutation is rolled
back (and a successful mutation whose terminal audit cannot be committed is also
rolled back, so no unaudited mutation ever persists). The internal
``AuditOutcome`` distinguishes every reconciliation state.
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from json import dumps
from pathlib import Path
from typing import Callable
from uuid import uuid4

from voscus.db.store import append_audit_event
from voscus.guarded_files.authorization import (
    CapabilityRegistry,
    FilesystemExecutionCapability,
)
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    AuthorizationMismatchError,
    CrossDeviceMoveError,
    ExecutionFailedError,
    PathAlreadyExistsError,
    PreflightStaleError,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import (
    ActorIdentity,
    AuditOutcome,
    FilesystemActionRequest,
    FilesystemDeleteResult,
    FilesystemMkdirResult,
    FilesystemMoveResult,
    FilesystemOperation,
    FilesystemPreflightAssessment,
    FilesystemReadResult,
    FilesystemRenameResult,
    FilesystemResult,
    FilesystemWriteResult,
)
from voscus.guarded_files import preflight

__all__ = ["FilesystemExecutor"]

_log = logging.getLogger(__name__)

_TEMP_PREFIX = ".voscus_tmp_"


def _rename_no_replace(src: str, dst: str) -> None:
    """Move ``src`` to ``dst`` atomically, failing if ``dst`` already exists.

    ``os.replace`` is deliberately NOT used: it overwrites an existing
    destination through a race. On Windows ``os.rename`` already fails when the
    destination exists. On POSIX a hard link + unlink gives atomic no-overwrite
    semantics for files; directories fall back to ``renameat2(RENAME_NOREPLACE)``
    when available, else the operation is refused rather than risking a clobber.
    """
    if os.path.exists(dst) or os.path.islink(dst):
        raise PathAlreadyExistsError()
    if os.name == "nt":
        try:
            os.rename(src, dst)  # Windows rename fails if dst exists
        except FileExistsError as exc:
            raise PathAlreadyExistsError() from exc
        return
    if _renameat2_noreplace(src, dst):
        return
    if os.path.isdir(src):
        raise CrossDeviceMoveError(
            detail="atomic no-replace directory rename is unavailable on this platform"
        )
    try:
        os.link(src, dst)  # fails atomically if dst exists
    except FileExistsError as exc:
        raise PathAlreadyExistsError() from exc
    os.unlink(src)


def _renameat2_noreplace(src: str, dst: str) -> bool:
    """Attempt renameat2(RENAME_NOREPLACE) on Linux; return True on success."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = getattr(libc, "renameat2", None)
        if renameat2 is None:
            return False
        at_fdcwd = -100
        rename_noreplace = 1
        result = renameat2(
            at_fdcwd,
            os.fsencode(src),
            at_fdcwd,
            os.fsencode(dst),
            rename_noreplace,
        )
        if result == 0:
            return True
        errno = ctypes.get_errno()
        if errno == 17:  # EEXIST
            raise PathAlreadyExistsError()
        return False
    except OSError:
        return False


class MutationPhase(str, Enum):
    """How far a mutating operation progressed, for failure/recovery decisions."""

    NOT_STARTED = "not_started"
    RECOVERY_PREPARED = "recovery_prepared"  # backup/quarantine dir made, target intact
    PARTIALLY_MUTATED = "partially_mutated"  # >=1 externally visible step done
    MUTATION_COMPLETE = "mutation_complete"  # requested mutation fully applied
    RECOVERED = "recovered"
    STATE_UNKNOWN = "state_unknown"


@dataclass
# pylint: disable=too-many-instance-attributes
class _MutationProgress:
    """Operation-aware journal of exactly what changed, recorded in place (R31/R34).

    Recovery reverses the recorded steps; ``retry_safe`` is derived, never assumed
    from a bare "did anything change" boolean (R32).
    """

    phase: MutationPhase = MutationPhase.NOT_STARTED
    op_dirs: list[Path] = field(default_factory=list)  # recovery op-dirs to clean up
    backup_target: tuple[Path, Path] | None = None  # (backup_payload, original_target)
    quarantine_source: tuple[Path, Path] | None = None  # (payload, original)
    quarantine_dest: tuple[Path, Path] | None = None  # (payload, original)
    created_dirs: list[Path] = field(default_factory=list)  # reverse-removal order
    destination_written: Path | None = None
    was_new_file: bool = False
    source_moved: tuple[Path, Path] | None = None  # (now_at, original_src)

    @property
    def retry_safe(self) -> bool:
        """True only when no target state changed and no artifact remains."""
        return self.phase is MutationPhase.NOT_STARTED and not self.op_dirs


# Errors already typed/sanitized that should propagate unchanged.
_PASSTHROUGH_ERRORS = (
    PreflightStaleError,
    ExecutionFailedError,
    AuthorizationMismatchError,
    PathAlreadyExistsError,
    CrossDeviceMoveError,
)
_ACTOR_TYPES = {"agent", "human", "system", "admin"}


class FilesystemExecutor:
    """Executes an authorized operation with revalidation, recovery, and audit."""

    def __init__(
        self,
        config: GuardedFilesystemConfig,
        registry: CapabilityRegistry,
        *,
        active_policy_digest: Callable[[], str],
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._registry = registry
        self._active_policy_digest = active_policy_digest
        self._clock = clock or (lambda: datetime.now(UTC))

    def execute(  # pylint: disable=too-many-arguments
        self,
        request: FilesystemActionRequest,
        capability: FilesystemExecutionCapability,
        *,
        actor: ActorIdentity,
        conn: sqlite3.Connection,
        git_inspector: GitInspector,
    ) -> FilesystemResult:
        """Claim, revalidate, execute (with recovery), and audit one operation.

        The single-use capability is claimed atomically FIRST, so a replayed or
        expired capability is rejected before (and independently of) any observed
        state drift or database access.
        """
        self._registry.claim(capability)
        try:
            if self._active_policy_digest() != capability.policy_digest:
                raise AuthorizationMismatchError(detail="active policy digest changed")
            fresh = self._revalidate(request, actor, capability, git_inspector)
        except Exception as exc:
            self._registry.release(capability)  # nothing changed
            self._audit_prestart_failure(conn, capability, actor, exc)
            raise

        progress = _MutationProgress()
        started = False
        try:
            self._audit(
                conn, capability, fresh,
                event_type="guarded_fs_execution_started",
                actor=actor, extra={"stage": "execution_started"},
            )
            conn.commit()
            started = True
            result = self._dispatch(request, fresh, capability, actor, progress)
        except Exception as exc:  # pylint: disable=broad-except
            self._handle_failure(conn, capability, fresh, actor, exc, started, progress)
            if isinstance(exc, _PASSTHROUGH_ERRORS):
                raise
            raise ExecutionFailedError(detail=type(exc).__name__) from exc

        outcome = self._finalize_success(conn, capability, fresh, actor, result, progress)
        return self._with_outcome(result, outcome)

    # --- revalidation (TOCTOU) ---
    def _revalidate(
        self,
        request: FilesystemActionRequest,
        actor: ActorIdentity,
        capability: FilesystemExecutionCapability,
        git_inspector: GitInspector,
    ) -> FilesystemPreflightAssessment:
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

    # --- dispatch ---
    def _dispatch(  # pylint: disable=too-many-arguments
        self,
        request: FilesystemActionRequest,
        fresh: FilesystemPreflightAssessment,
        capability: FilesystemExecutionCapability,
        actor: ActorIdentity,
        progress: _MutationProgress,
    ) -> FilesystemResult:
        handlers = {
            FilesystemOperation.READ: self._do_read,
            FilesystemOperation.WRITE: self._do_write,
            FilesystemOperation.DELETE: self._do_delete,
            FilesystemOperation.MKDIR: self._do_mkdir,
            FilesystemOperation.RENAME: self._do_rename,
            FilesystemOperation.MOVE: self._do_move,
        }
        _ = actor
        return handlers[request.operation](request, fresh, capability, progress)

    def _base_kwargs(
        self, fresh: FilesystemPreflightAssessment, capability: FilesystemExecutionCapability
    ) -> dict[str, object]:
        return {
            "operation": fresh.request.operation,
            "operation_id": capability.operation_id,
            "decision": capability.decision,
            "warnings": capability.warnings,
            "source": fresh.source.workspace_relative or fresh.source.requested_path,
            "destination": (
                fresh.destination.workspace_relative if fresh.destination else None
            ),
            "audit_outcome": AuditOutcome.NOT_STARTED,
        }

    def _do_read(self, _request, fresh, capability, _progress) -> FilesystemReadResult:
        path = fresh.source.absolute_path
        size = os.path.getsize(path)
        if size > self._config.max_read_bytes:
            raise ExecutionFailedError(detail="file exceeds max read size")
        with open(path, "rb") as handle:
            data = handle.read()
        # Hash and decode come from the SAME byte stream (no re-read).
        sha = hashlib.sha256(data).hexdigest()
        try:
            text: bytes | str = data.decode("utf-8")
            encoding: str | None = "utf-8"
        except UnicodeDecodeError:
            text = data
            encoding = None
        return FilesystemReadResult(
            **self._base_kwargs(fresh, capability),
            size_bytes=size, sha256=sha, encoding=encoding, content=text,
        )

    def _do_write(self, request, fresh, capability, progress) -> FilesystemWriteResult:
        data = request.content_bytes() or b""
        # Size limit enforced BEFORE any temp file or directory is created.
        if len(data) > self._config.max_write_bytes:
            raise ExecutionFailedError(detail="content exceeds max write size")
        dest = fresh.source.absolute_path
        if request.create_parents:
            self._create_missing_parents(Path(dest), progress)
        elif not os.path.isdir(os.path.dirname(dest)):
            raise ExecutionFailedError(detail="parent directory does not exist")

        overwrote = fresh.source.exists
        previous_sha = fresh.source.identity.sha256 if overwrote else None
        previous_size = fresh.source.identity.size if overwrote else None
        mode = None
        backup_created = False
        if overwrote:
            mode = self._existing_mode(dest)
            if self._config.backup_enabled:
                self._prepare_backup(dest, capability.operation_id, fresh, progress)
                backup_created = True
        self._perform_atomic_write(dest, data, mode, progress, new_file=not overwrote)
        new_sha = hashlib.sha256(data).hexdigest()
        return FilesystemWriteResult(
            **self._base_kwargs(fresh, capability),
            created=not overwrote, overwrote=overwrote,
            previous_sha256=previous_sha, new_sha256=new_sha,
            previous_size=previous_size, new_size=len(data),
            backup_created=backup_created,
        )

    def _do_delete(self, _request, fresh, capability, progress) -> FilesystemDeleteResult:
        target = fresh.source.absolute_path
        was_dir = fresh.source.is_dir
        quarantine_id = None
        quarantined = False
        if self._config.quarantine_enabled:
            quarantine_id = self._quarantine(
                target, capability.operation_id, fresh, progress, role="source"
            )
            quarantined = True
        else:  # pragma: no cover - quarantine disabled path
            if was_dir:
                os.rmdir(target)
            else:
                os.unlink(target)
            progress.phase = MutationPhase.MUTATION_COMPLETE
        return FilesystemDeleteResult(
            **self._base_kwargs(fresh, capability),
            was_directory=was_dir,
            entries_removed=fresh.impact.total_entry_count,
            quarantined=quarantined, quarantine_id=quarantine_id,
        )

    def _do_mkdir(self, _request, fresh, capability, progress) -> FilesystemMkdirResult:
        created: list[str] = []
        already = fresh.source.exists
        if not already:
            for rel in fresh.impact.directories_to_create:
                abs_dir = self._config.workspace_root / rel
                if self._mkdir_one(abs_dir, progress):
                    created.append(rel)
            if created:
                progress.phase = MutationPhase.MUTATION_COMPLETE
        return FilesystemMkdirResult(
            **self._base_kwargs(fresh, capability),
            directories_created=tuple(created), already_existed=already,
        )

    def _do_rename(self, request, fresh, capability, progress) -> FilesystemRenameResult:
        overwrote, quarantined = self._move_impl(request, fresh, capability, progress)
        return FilesystemRenameResult(
            **self._base_kwargs(fresh, capability),
            overwrote=overwrote, quarantined_destination=quarantined,
        )

    def _do_move(self, request, fresh, capability, progress) -> FilesystemMoveResult:
        overwrote, quarantined = self._move_impl(request, fresh, capability, progress)
        return FilesystemMoveResult(
            **self._base_kwargs(fresh, capability),
            overwrote=overwrote, quarantined_destination=quarantined,
            entries_moved=fresh.impact.total_entry_count,
        )

    def _move_impl(
        self, request, fresh, capability, progress
    ) -> tuple[bool, bool]:
        assert fresh.destination is not None
        src = fresh.source.absolute_path
        dst = fresh.destination.absolute_path
        overwrote = fresh.destination.exists
        quarantined = False
        if request.create_parents:
            self._create_missing_parents(Path(dst), progress)
        if overwrote:
            # Quarantine the destination first so the final move is no-replace.
            self._quarantine(
                dst, capability.operation_id, fresh, progress, role="destination"
            )
            quarantined = True
        self._perform_rename(src, dst, progress)
        return overwrote, quarantined

    # --- mutating primitives: syscall + progress recorded adjacently (R34) ---
    def _perform_atomic_write(  # pylint: disable=too-many-arguments
        self, dest: str, data: bytes, mode: int | None,
        progress: _MutationProgress, *, new_file: bool,
    ) -> None:
        self._atomic_write(dest, data, mode)
        progress.destination_written = Path(dest)
        progress.was_new_file = new_file
        progress.phase = MutationPhase.MUTATION_COMPLETE

    def _perform_rename(self, src: str, dst: str, progress: _MutationProgress) -> None:
        _rename_no_replace(src, dst)
        progress.source_moved = (Path(dst), Path(src))
        progress.phase = MutationPhase.MUTATION_COMPLETE

    def _mkdir_one(self, abs_dir: Path, progress: _MutationProgress) -> bool:
        try:
            os.mkdir(abs_dir)
        except FileExistsError:
            return False
        progress.created_dirs.append(abs_dir)
        progress.phase = MutationPhase.PARTIALLY_MUTATED
        return True

    def _create_missing_parents(self, dest: Path, progress: _MutationProgress) -> None:
        """Create each missing parent directory, recording it for recovery."""
        missing: list[Path] = []
        current = dest.parent
        while not current.exists():
            missing.append(current)
            current = current.parent
        for directory in reversed(missing):
            self._mkdir_one(directory, progress)

    def _atomic_write(self, dest: str, data: bytes, mode: int | None) -> None:
        directory = os.path.dirname(dest)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=_TEMP_PREFIX)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if mode is not None:
                os.chmod(tmp, mode)
            os.replace(tmp, dest)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @staticmethod
    def _existing_mode(path: str) -> int | None:
        try:
            return os.stat(path).st_mode & 0o777
        except OSError:
            return None

    def _ensure_state_dir(self, root: Path, operation_id: str) -> Path:
        """Create an exclusive, non-symlink op directory under a protected root."""
        state_root = self._config.state_root
        for candidate in (state_root, root):
            if candidate.exists() and candidate.is_symlink():
                raise ExecutionFailedError(detail="protected state root is a symlink")
        root.mkdir(parents=True, exist_ok=True)
        op_dir = root / f"{operation_id}_{uuid4().hex}"
        os.mkdir(op_dir, mode=0o700)  # exclusive: fails if it already exists
        return op_dir

    def _prepare_backup(
        self, path: str, operation_id: str,
        fresh: FilesystemPreflightAssessment, progress: _MutationProgress,
    ) -> None:
        op_dir = self._ensure_state_dir(self._config.backup_root, operation_id)
        progress.op_dirs.append(op_dir)
        progress.phase = MutationPhase.RECOVERY_PREPARED
        payload = op_dir / "payload"
        with open(path, "rb") as src, open(payload, "wb") as dst:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                dst.write(chunk)
        self._write_recovery_metadata(op_dir, path, fresh, kind="backup")
        progress.backup_target = (payload, Path(path))

    def _quarantine(  # pylint: disable=too-many-arguments
        self, path: str, operation_id: str,
        fresh: FilesystemPreflightAssessment, progress: _MutationProgress,
        *, role: str,
    ) -> str:
        op_dir = self._ensure_state_dir(self._config.quarantine_root, operation_id)
        progress.op_dirs.append(op_dir)
        progress.phase = MutationPhase.RECOVERY_PREPARED
        # Same-device check: quarantine must be atomic (no copy+delete).
        if self._device_of(path) != self._device_of(str(op_dir)):
            raise CrossDeviceMoveError(detail="quarantine crosses a filesystem boundary")
        payload = op_dir / "payload"
        _rename_no_replace(path, str(payload))
        self._write_recovery_metadata(op_dir, path, fresh, kind=f"quarantine:{role}")
        if role == "source":
            progress.quarantine_source = (payload, Path(path))
            progress.phase = MutationPhase.MUTATION_COMPLETE
        else:
            progress.quarantine_dest = (payload, Path(path))
            progress.phase = MutationPhase.PARTIALLY_MUTATED
        return op_dir.name

    def _write_recovery_metadata(
        self, op_dir: Path, original_abs: str,
        fresh: FilesystemPreflightAssessment, *, kind: str,
    ) -> None:
        try:
            rel = Path(original_abs).relative_to(self._config.workspace_root).as_posix()
        except ValueError:  # pragma: no cover - defensive
            rel = Path(original_abs).name
        metadata = {
            "kind": kind, "original_relative_path": rel,
            "operation_id": op_dir.name, "created_at": self._clock().isoformat(),
            "size": fresh.source.identity.size,
            "mtime_ns": fresh.source.identity.mtime_ns,
            "original_sha256": fresh.source.identity.sha256,
        }
        (op_dir / "metadata.json").write_text(dumps(metadata), encoding="utf-8")

    @staticmethod
    def _device_of(path: str) -> int | None:
        try:
            return os.stat(path).st_dev
        except OSError:
            return None

    # --- recovery / cleanup ---
    def _recover(self, progress: _MutationProgress) -> bool:
        """Reverse the recorded mutation steps; return True iff fully restored."""
        try:
            if progress.source_moved is not None:
                now_at, original = progress.source_moved
                _rename_no_replace(str(now_at), str(original))
                progress.source_moved = None
            if progress.destination_written is not None:
                self._restore_destination(progress)
            if progress.quarantine_dest is not None:
                payload, original = progress.quarantine_dest
                _rename_no_replace(str(payload), str(original))
                progress.quarantine_dest = None
            if progress.quarantine_source is not None:
                payload, original = progress.quarantine_source
                _rename_no_replace(str(payload), str(original))
                progress.quarantine_source = None
            for directory in reversed(progress.created_dirs):
                if directory.is_dir():
                    os.rmdir(directory)
            progress.created_dirs.clear()
        except OSError:
            return False
        progress.phase = MutationPhase.RECOVERED
        return True

    def _restore_destination(self, progress: _MutationProgress) -> None:
        dest = progress.destination_written
        assert dest is not None
        if progress.backup_target is not None:
            payload, _original = progress.backup_target
            with open(payload, "rb") as handle:
                data = handle.read()
            self._atomic_write(str(dest), data, self._existing_mode(str(dest)))
            progress.backup_target = None
        elif progress.was_new_file and dest.exists():
            os.unlink(dest)
        progress.destination_written = None

    def _cleanup_op_dirs(self, progress: _MutationProgress) -> bool:
        """Remove this operation's recovery op-dirs (trusted internal state)."""
        ok = True
        for op_dir in progress.op_dirs:
            try:
                # op_dirs are Voscus-owned, exclusively-created, non-symlink UUID
                # dirs under .voscus — safe to remove wholesale.
                shutil.rmtree(op_dir, ignore_errors=False)
            except OSError:
                ok = False
        if ok:
            progress.op_dirs.clear()
        return ok

    # --- failure handling ---
    def _handle_failure(  # pylint: disable=too-many-arguments
        self, conn, capability, fresh, actor, exc, started, progress,
    ) -> None:
        if not started or progress.phase is MutationPhase.NOT_STARTED:
            self._registry.release(capability)
            outcome = AuditOutcome.FAILED_BEFORE_CHANGE
        elif progress.phase is MutationPhase.RECOVERY_PREPARED:
            if self._cleanup_op_dirs(progress):
                self._registry.release(capability)
                outcome = AuditOutcome.FAILED_AFTER_RECOVERY_PREPARATION
            else:
                self._registry.consume(capability)
                outcome = AuditOutcome.PARTIAL_MUTATION_STATE_UNKNOWN
                self._reconcile_log(capability, outcome)
        else:  # PARTIALLY_MUTATED / MUTATION_COMPLETE
            self._registry.consume(capability)
            if self._recover(progress):
                self._cleanup_op_dirs(progress)
                outcome = AuditOutcome.PARTIAL_MUTATION_RECOVERED
            else:
                outcome = AuditOutcome.STATE_UNKNOWN
                self._reconcile_log(capability, outcome)
        self._safe_audit_failure(conn, capability, fresh, actor, exc, outcome)

    def _finalize_success(  # pylint: disable=too-many-arguments
        self, conn, capability, fresh, actor, result, progress,
    ) -> AuditOutcome:
        try:
            self._audit(
                conn, capability, fresh, event_type="guarded_fs_executed",
                actor=actor, extra={"stage": "executed", "result": result.to_dict()},
            )
            conn.commit()
        except sqlite3.Error:
            return self._recover_after_audit_failure(capability, progress)
        self._registry.consume(capability)
        return AuditOutcome.SUCCEEDED

    def _recover_after_audit_failure(
        self, capability: FilesystemExecutionCapability, progress: _MutationProgress,
    ) -> AuditOutcome:
        """Terminal audit could not be committed — never leave an unaudited change."""
        self._registry.consume(capability)
        if progress.phase is MutationPhase.NOT_STARTED:
            # Read (or a no-op mutation): nothing to roll back.
            return AuditOutcome.SUCCEEDED_AUDIT_FAILED
        if self._recover(progress):
            self._cleanup_op_dirs(progress)
            return AuditOutcome.MUTATION_RECOVERED_AFTER_AUDIT_FAILURE
        self._reconcile_log(capability, AuditOutcome.STATE_UNKNOWN)
        return AuditOutcome.STATE_UNKNOWN

    def _reconcile_log(
        self, capability: FilesystemExecutionCapability, outcome: AuditOutcome
    ) -> None:
        """High-severity, sanitized reconciliation record (no paths/contents)."""
        _log.error(
            "voscus.guarded_fs.reconcile",
            extra={
                "capability_id": capability.capability_id,
                "operation_id": capability.operation_id,
                "outcome": outcome.value,
            },
        )

    # --- audit ---
    def _audit(  # pylint: disable=too-many-arguments
        self, conn: sqlite3.Connection,
        capability: FilesystemExecutionCapability,
        fresh: FilesystemPreflightAssessment, *,
        event_type: str, actor: ActorIdentity, extra: dict[str, object],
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
            action_id=capability.action_id,
            decision_id=capability.decision_id,
            decision=capability.decision, metadata=metadata,
        )

    def _safe_audit_failure(  # pylint: disable=too-many-arguments
        self, conn, capability, fresh, actor, exc, outcome: AuditOutcome,
    ) -> None:
        try:
            self._audit(
                conn, capability, fresh, event_type="guarded_fs_failed",
                actor=actor, extra={
                    "stage": "failed",
                    "failure_code": getattr(exc, "code", "execution_failed"),
                    "outcome": outcome.value,
                },
            )
            conn.commit()
        except sqlite3.Error:
            pass

    def _audit_prestart_failure(
        self, conn: sqlite3.Connection,
        capability: FilesystemExecutionCapability,
        actor: ActorIdentity, exc: Exception,
    ) -> None:
        """Audit a capability rejection that happens before any mutation."""
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "capability": capability.audit_summary(),
            "stage": "failed",
            "failure_code": getattr(exc, "code", "execution_failed"),
            "outcome": AuditOutcome.FAILED_BEFORE_CHANGE.value,
        }
        try:
            append_audit_event(
                conn, event_type="guarded_fs_failed",
                actor_type=(
                    actor.actor_type if actor.actor_type in _ACTOR_TYPES else "system"
                ),
                actor_id=actor.actor_id,
            action_id=capability.action_id,
            decision_id=capability.decision_id,
                decision=capability.decision, metadata=metadata,
            )
            conn.commit()
        except sqlite3.Error:
            pass

    @staticmethod
    def _with_outcome(result: FilesystemResult, outcome: AuditOutcome) -> FilesystemResult:
        return replace(result, audit_outcome=outcome)
