"""TrustedObserverService — the composable, stable connector seam (O11).

Runs the applicable analyzers over supplied content and merges their contributions
into one authoritative ``TrustedObserverFindings``. The service is **pure** (no I/O):
connectors own the I/O (git diff, request bytes, argv) and pass content in, which
keeps it trivially testable and connector-agnostic. Future observers are internal
analyzer additions — the ``inspect_*`` seam the connectors call never changes.
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable, Sequence

from voscus.observers import content_scan, git_analysis, sensitive_paths, shell_analysis
from voscus.observers.models import ObserverLimits, SourceKind, TrustedObserverFindings

__all__ = ["TrustedObserverService"]

_MAX_DECODE_BYTES = 8_388_608  # never decode more than 8 MiB of proposed bytes


class TrustedObserverService:
    """Derives trusted findings from proposed content (staged diff / bytes / argv)."""

    def __init__(self, limits: ObserverLimits, *, files_config: Any = None) -> None:
        self._limits = limits
        self._files_config = files_config

    def inspect_git_operation(
        self, *, diff_text: str, changed_paths: Iterable[str] = (),
        pre_truncated: bool = False, pre_stop_reason: str | None = None,
    ) -> TrustedObserverFindings:
        """Inspect a staged git diff (commit): secret scan + magnitude + sensitivity."""
        return git_analysis.analyze_git_commit(
            diff_text, changed_paths, self._limits, self._files_config,
            pre_truncated=pre_truncated, pre_stop_reason=pre_stop_reason,
        )

    def inspect_file_write(
        self, *, path: str, content: bytes | str,
    ) -> TrustedObserverFindings:
        """Inspect the exact bytes a write would persist (before writing)."""
        text, binary, unsupported = _decode(content)
        digest = hashlib.sha256(
            content if isinstance(content, bytes) else content.encode("utf-8", "replace")
        ).hexdigest()
        sensitive = sensitive_paths.classify_paths([path], self._files_config)
        if binary or unsupported:
            reason = "binary_file" if binary else "unsupported_encoding"
            return TrustedObserverFindings(
                source_kind=SourceKind.FILE_WRITE, content_digest=digest,
                files_changed=1, target_files=sensitive, sensitive_paths=sensitive,
                scan_truncated=True, scan_stop_reason=reason,
                analyzer_outcomes={"credential_scan": "skipped",
                                   "sensitive_path": "completed"},
            )
        secrets = content_scan.scan_text(text, self._limits)
        return TrustedObserverFindings(
            source_kind=SourceKind.FILE_WRITE, content_digest=digest,
            files_changed=1, target_files=sensitive, sensitive_paths=sensitive,
            added_lines=text.count("\n") + (1 if text and not text.endswith("\n") else 0),
            secret_detected=secrets.secret_detected, secret_types=secrets.secret_types,
            credential_signal=secrets.secret_detected,
            large_change=len(content) > self._limits.max_bytes_per_file,
            scan_truncated=secrets.truncated, scan_stop_reason=secrets.stop_reason,
            analyzer_outcomes={"credential_scan": "truncated" if secrets.truncated
                               else "completed", "sensitive_path": "completed"},
        )

    def inspect_shell_command(
        self, *, executable: str, argv: Sequence[str], declared_paths: Iterable[str] = (),
    ) -> TrustedObserverFindings:
        """Inspect a parsed shell command (force-push / history-rewrite / permission)."""
        analysis = shell_analysis.analyze_command(executable, argv)
        sensitive = sensitive_paths.classify_paths(declared_paths, self._files_config)
        command_repr = "\x00".join([executable, *(str(a) for a in argv)])
        digest = hashlib.sha256(command_repr.encode("utf-8", "replace")).hexdigest()
        return TrustedObserverFindings(
            source_kind=SourceKind.SHELL_COMMAND, content_digest=digest,
            target_files=sensitive, sensitive_paths=sensitive,
            force_push=analysis.force_push, history_rewrite=analysis.history_rewrite,
            permission_signal=analysis.permission_signal,
            analyzer_outcomes={"shell_history": "completed", "sensitive_path": "completed"},
        )


def _decode(content: bytes | str) -> tuple[str, bool, bool]:
    """Return (text, is_binary, unsupported_encoding). Bounded; fail closed."""
    if isinstance(content, str):
        return content[:_MAX_DECODE_BYTES], False, False
    chunk = content[:_MAX_DECODE_BYTES]
    if b"\x00" in chunk:
        return "", True, False
    try:
        return chunk.decode("utf-8"), False, False
    except UnicodeDecodeError:
        return "", False, True
