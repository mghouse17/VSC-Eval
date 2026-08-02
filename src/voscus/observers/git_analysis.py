"""Assemble trusted findings for a git commit from its staged diff (O3, O5).

Combines the bounded diff parse, the credential scan of the **added** content, the
sensitive-path union, and the config-driven magnitude booleans into one
``TrustedObserverFindings``. Pure — the caller supplies the diff text.
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable

from voscus.observers import content_scan, diff_analysis, sensitive_paths
from voscus.observers.models import ObserverLimits, SourceKind, TrustedObserverFindings

__all__ = ["analyze_git_commit"]


def analyze_git_commit(  # pylint: disable=too-many-arguments
    diff_text: str,
    changed_paths: Iterable[str],
    limits: ObserverLimits,
    files_config: Any = None,
    *,
    pre_truncated: bool = False,
    pre_stop_reason: str | None = None,
) -> TrustedObserverFindings:
    """Derive commit findings from the staged unified diff + changed paths."""
    diff = diff_analysis.analyze_staged_diff(
        diff_text, limits, pre_truncated=pre_truncated, pre_stop_reason=pre_stop_reason
    )
    secrets = content_scan.scan_text(diff.added_content, limits)
    all_paths = tuple(dict.fromkeys((*diff.files, *changed_paths)))
    path_limit_hit = len(all_paths) > limits.max_files
    paths = all_paths[:limits.max_files]
    sensitive = sensitive_paths.classify_paths(paths, files_config)
    truncated = diff.truncated or secrets.truncated or path_limit_hit
    stop_reason = diff.stop_reason or secrets.stop_reason or (
        "max_files" if path_limit_hit else None
    )
    outcomes = {
        "diff_magnitude": "truncated" if diff.truncated else "completed",
        "credential_scan": "truncated" if secrets.truncated else "completed",
        "sensitive_path": "completed",
    }
    return TrustedObserverFindings(
        source_kind=SourceKind.STAGED_DIFF,
        content_digest=hashlib.sha256(diff_text.encode("utf-8", "replace")).hexdigest(),
        files_changed=len(paths),
        target_files=sensitive,
        added_lines=diff.added_lines,
        removed_lines=diff.removed_lines,
        deleted_files=diff.deleted_files,
        sensitive_paths=sensitive,
        secret_detected=secrets.secret_detected,
        secret_types=secrets.secret_types,
        credential_signal=secrets.secret_detected,
        large_change=diff.added_lines + diff.removed_lines > limits.large_change_lines,
        large_deletion=diff.removed_lines > limits.large_deletion_lines,
        scan_truncated=truncated,
        scan_stop_reason=stop_reason,
        analyzer_outcomes=outcomes,
    )
