"""Executable resolution, canonicalization, hashing, and trust (S2, D2).

Resolution uses the server-controlled base environment (a requested PATH never
changes it). Trust is established only by a canonical path (optionally pinned to a
SHA-256); a basename is a lookup request, never trust evidence. Script/module
interpreter execution binds the script content hash.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.interpreters import classify, first_script_arg
from voscus.guarded_shell.models import (
    ExecutableAssessment,
    InterpreterMode,
    PrivilegeAssessment,
)

__all__ = ["assess_executable", "assess_privilege", "hash_file"]

_PRIVILEGE_TOKENS = frozenset({"sudo", "su", "doas", "pkexec", "runas", "runas.exe"})


def hash_file(path: str, max_bytes: int) -> tuple[str | None, str]:
    """Return (sha256, status) for a regular file within ``max_bytes``."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return None, "error"
    if size > max_bytes:
        return None, "too_large"
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None, "error"
    return digest.hexdigest(), "ok"


def _resolve(executable: str, config: GuardedShellConfig) -> str | None:
    """Resolve an executable to an absolute path using the base environment.

    A basename is looked up on the *server* PATH (never a request-supplied one).
    An explicit path is used as-is. Returns None if it cannot be resolved.
    """
    if os.path.sep in executable or (os.path.altsep and os.path.altsep in executable):
        candidate = executable
        if not os.path.isabs(candidate):
            candidate = str(config.workspace_root / candidate)
        return candidate if os.path.exists(candidate) else None
    found = shutil.which(executable)  # uses the server's PATH, not the request's
    return found


def assess_executable(  # pylint: disable=too-many-locals
    executable: str, arguments: tuple[str, ...], config: GuardedShellConfig
) -> ExecutableAssessment:
    """Resolve, canonicalize, hash, and trust-classify the executable."""
    resolved = _resolve(executable, config)
    interpreter_mode = classify(executable, arguments)
    if resolved is None:
        return ExecutableAssessment(
            requested=executable, resolved_path=None, exists=False, is_file=False,
            interpreter_mode=interpreter_mode,
        )
    canonical = os.path.realpath(resolved)
    exists = os.path.isfile(canonical)
    device = inode = size = mtime_ns = None
    sha256 = None
    hash_status = "not_applicable"
    if exists:
        try:
            st = os.stat(canonical)
            device, inode = st.st_dev or None, st.st_ino or None
            size, mtime_ns = st.st_size, st.st_mtime_ns
        except OSError:
            exists = False
        sha256, hash_status = hash_file(canonical, config.max_hash_bytes)

    workspace_relative, in_workspace = _workspace_relative(canonical, config)
    trusted = exists and config.is_allowlisted(canonical, sha256)
    # In-workspace executables are never trusted by path alone (must be hash-pinned).
    if in_workspace and not config.is_hash_pinned(canonical):
        trusted = False

    script_path, script_sha256 = _script_identity(
        interpreter_mode, arguments, config
    )
    return ExecutableAssessment(
        requested=executable, resolved_path=canonical, exists=exists,
        is_file=exists, device=device, inode=inode, size=size, mtime_ns=mtime_ns,
        sha256=sha256, hash_status=hash_status, trusted=trusted,
        in_workspace=in_workspace, workspace_relative=workspace_relative,
        interpreter_mode=interpreter_mode, script_path=script_path,
        script_sha256=script_sha256,
    )


def _workspace_relative(
    canonical: str, config: GuardedShellConfig
) -> tuple[str | None, bool]:
    try:
        rel = Path(canonical).resolve().relative_to(config.workspace_root)
        return rel.as_posix(), True
    except ValueError:
        return None, False


def _script_identity(
    mode: InterpreterMode, arguments: tuple[str, ...], config: GuardedShellConfig
) -> tuple[str | None, str | None]:
    if mode not in (InterpreterMode.SCRIPT_FILE, InterpreterMode.MODULE):
        return None, None
    script = first_script_arg(arguments)
    if not script:
        return None, None
    candidate = script if os.path.isabs(script) else str(config.workspace_root / script)
    if not os.path.isfile(candidate):
        return script, None
    sha256, status = hash_file(candidate, config.max_hash_bytes)
    return script, (sha256 if status == "ok" else None)


def assess_privilege(
    executable: str, arguments: tuple[str, ...],
    requested_privilege: str | None,
) -> PrivilegeAssessment:
    """Detect privilege-escalation tokens and root/admin execution context."""
    tokens = tuple(
        t for t in (os.path.basename(executable).lower(), *[a.lower() for a in arguments])
        if t in _PRIVILEGE_TOKENS
    )
    escalation = bool(tokens) or bool(requested_privilege)
    return PrivilegeAssessment(
        escalation_requested=escalation,
        running_as_root=_running_as_root(),
        tokens=tokens,
    )


def _running_as_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None:
        try:
            return geteuid() == 0
        except OSError:  # pragma: no cover - platform dependent
            return False
    return False  # Windows admin detection is best-effort / out of scope
