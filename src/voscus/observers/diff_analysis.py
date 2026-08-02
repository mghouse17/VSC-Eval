"""Bounded parsing of a staged unified diff (O5).

Deterministic parse of ``git diff --cached --unified=0 --no-color`` output — machine
format, never localized text. Extracts added/removed line counts, deleted files,
touched paths, and the **added/modified content only** (for secret scanning), bounded
by a line limit (truncation ⇒ fail-closed flags).
"""

from __future__ import annotations

from dataclasses import dataclass

from voscus.observers.models import ObserverLimits

__all__ = ["DiffAnalysis", "analyze_staged_diff"]


@dataclass(frozen=True)
class DiffAnalysis:
    """Deterministic facts derived from a staged unified diff."""

    files: tuple[str, ...]
    added_lines: int
    removed_lines: int
    deleted_files: int
    added_content: str            # added lines only, for secret scanning
    truncated: bool = False
    stop_reason: str | None = None


def _strip_prefix(path: str) -> str:
    for prefix in ("a/", "b/"):
        if path.startswith(prefix):
            return path[2:]
    return path


def analyze_staged_diff(  # pylint: disable=too-many-branches,too-many-locals
    diff_text: str, limits: ObserverLimits, *, pre_truncated: bool = False,
    pre_stop_reason: str | None = None,
) -> DiffAnalysis:
    """Parse a unified diff into bounded, deterministic facts + added content."""
    files: list[str] = []
    seen: set[str] = set()
    added_lines = removed_lines = deleted_files = 0
    added: list[str] = []
    truncated = pre_truncated
    stop_reason = pre_stop_reason

    for index, line in enumerate(diff_text.splitlines()):
        if index >= limits.max_diff_lines:
            truncated, stop_reason = True, stop_reason or "max_lines"
            break
        if line.startswith("diff --git "):
            parts = line.split(" ")
            if len(parts) >= 4:
                path = _strip_prefix(parts[3])
                if path and path not in seen:
                    if len(files) >= limits.max_files:
                        truncated, stop_reason = True, stop_reason or "max_files"
                        break
                    seen.add(path)
                    files.append(path)
        elif line.startswith("deleted file mode"):
            deleted_files += 1
        elif line.startswith("+++ ") or line.startswith("--- "):
            continue  # file headers, not content
        elif line.startswith("+"):
            added_lines += 1
            added.append(line[1:])
        elif line.startswith("-"):
            removed_lines += 1

    added_content = "\n".join(added)
    if len(added_content) > limits.max_total_bytes:
        added_content = added_content[: limits.max_total_bytes]
        truncated, stop_reason = True, stop_reason or "max_bytes"
    return DiffAnalysis(
        files=tuple(files), added_lines=added_lines, removed_lines=removed_lines,
        deleted_files=deleted_files, added_content=added_content,
        truncated=truncated, stop_reason=stop_reason,
    )
