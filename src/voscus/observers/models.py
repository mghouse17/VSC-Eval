"""Typed, safe models for the trusted content observers (O3, O3a, O8).

``TrustedObserverFindings`` is the **single authoritative representation** of trusted
facts. Normalization projects it once into the two engine channels
(``apply_to_observation`` → ``ConnectorObservation`` fields; ``to_observed_payload``
→ ``payload.observed``) so they cannot drift. Findings carry only booleans, type
names, counts, and digests — never a matched secret value, raw line, raw file, or raw
diff.
"""

# pylint: disable=mixed-line-endings

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from voscus.config import Config
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.observers.errors import ObserverConfigError

__all__ = [
    "OBSERVER_VERSION",
    "ACTIVE_ANALYZERS",
    "SCAN_STOP_REASONS",
    "SourceKind",
    "ObserverLimits",
    "SecretScanResult",
    "TrustedObserverFindings",
]

OBSERVER_VERSION = 1
# Stable analyzer ids (O11) — recorded so an individual analyzer changing is auditable.
ACTIVE_ANALYZERS = ("credential_scan", "sensitive_path", "diff_magnitude", "shell_history")

# Fixed, documented vocabulary for scan_stop_reason (O3a).
SCAN_STOP_REASONS = frozenset(
    {"max_bytes", "max_lines", "max_files", "max_matches", "timeout",
     "binary_file", "unsupported_encoding"}
)

_DIGEST_KEY = {
    "staged_diff": "git_diff_sha256",
    "file_write": "file_content_sha256",
    "pull_request_content": "pull_request_content_sha256",
    "shell_command": "shell_command_sha256",
}


class SourceKind(str, Enum):
    """The kind of proposed content a findings object was derived from."""

    STAGED_DIFF = "staged_diff"
    FILE_WRITE = "file_write"
    PULL_REQUEST_CONTENT = "pull_request_content"
    SHELL_COMMAND = "shell_command"


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class ObserverLimits:
    """Bounded-execution limits (O8). Shared across sources in this task; structured
    so source-specific defaults can be added later under the same config model."""

    max_files: int = 1_000
    max_bytes_per_file: int = 1_048_576          # 1 MiB
    max_total_bytes: int = 5_242_880             # 5 MiB
    max_diff_lines: int = 50_000
    max_matches: int = 100
    timeout_ms: int = 2_000
    enable_entropy: bool = False                 # pattern-only by default (user decision)
    # Magnitude thresholds (O7) — single config source; the observer derives booleans.
    large_change_lines: int = 500
    large_deletion_lines: int = 100

    def __post_init__(self) -> None:
        for name in ("max_files", "max_bytes_per_file", "max_total_bytes",
                     "max_diff_lines", "max_matches", "timeout_ms",
                     "large_change_lines", "large_deletion_lines"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ObserverConfigError(f"{name} must be a positive integer")

    @classmethod
    def from_config(cls, config: type[Config] = Config) -> "ObserverLimits":
        """Build from the Voscus ``Config`` (fail-safe defaults)."""
        return cls(
            max_files=int(getattr(config, "VOSCUS_OBSERVER_MAX_FILES", cls.max_files)),
            max_bytes_per_file=int(
                getattr(config, "VOSCUS_OBSERVER_MAX_BYTES_PER_FILE", cls.max_bytes_per_file)
            ),
            max_total_bytes=int(
                getattr(config, "VOSCUS_OBSERVER_MAX_TOTAL_BYTES", cls.max_total_bytes)
            ),
            max_diff_lines=int(
                getattr(config, "VOSCUS_OBSERVER_MAX_DIFF_LINES", cls.max_diff_lines)
            ),
            max_matches=int(getattr(config, "VOSCUS_OBSERVER_MAX_MATCHES", cls.max_matches)),
            timeout_ms=int(getattr(config, "VOSCUS_OBSERVER_TIMEOUT_MS", cls.timeout_ms)),
            enable_entropy=bool(getattr(config, "VOSCUS_OBSERVER_ENABLE_ENTROPY", False)),
            large_change_lines=int(
                getattr(config, "VOSCUS_OBSERVER_LARGE_CHANGE_LINES", cls.large_change_lines)
            ),
            large_deletion_lines=int(
                getattr(config, "VOSCUS_OBSERVER_LARGE_DELETION_LINES", cls.large_deletion_lines)
            ),
        )


@dataclass(frozen=True, kw_only=True)
class SecretScanResult:
    """Result of a credential scan (never carries the matched value)."""

    secret_detected: bool = False
    secret_types: tuple[str, ...] = ()
    match_count: int = 0
    truncated: bool = False
    stop_reason: str | None = None

    def __post_init__(self) -> None:
        if self.stop_reason is not None and self.stop_reason not in SCAN_STOP_REASONS:
            raise ObserverConfigError(f"invalid scan stop_reason {self.stop_reason!r}")


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class TrustedObserverFindings:
    """The single authoritative representation of trusted content facts (R1)."""

    source_kind: SourceKind
    content_digest: str
    observer_version: int = OBSERVER_VERSION
    facts_source: str = CONNECTOR_OBSERVED
    files_changed: int = 0
    target_files: tuple[str, ...] = ()
    added_lines: int = 0
    removed_lines: int = 0
    deleted_files: int = 0
    sensitive_paths: tuple[str, ...] = ()
    secret_detected: bool = False
    secret_types: tuple[str, ...] = ()
    credential_signal: bool = False
    permission_signal: bool = False
    history_rewrite: bool = False
    force_push: bool = False
    large_change: bool = False
    large_deletion: bool = False
    scan_truncated: bool = False
    scan_stop_reason: str | None = None
    analyzer_outcomes: Mapping[str, str] = field(default_factory=dict)  # diagnostic only

    def to_observed_payload(self) -> dict[str, Any]:
        """Project the policy-facing ``payload.observed`` facts (O3).

        Only the keys applicable to this ``source_kind`` are emitted, so a fact the
        observer does not own (e.g. force_push for a staged diff) never collides with
        a connector-owned observed key.
        """
        observed: dict[str, Any] = {
            "secret_detected": self.secret_detected,
            "sensitive_path_touched": bool(self.sensitive_paths),
            "scan_truncated": self.scan_truncated,
        }
        if self.source_kind is SourceKind.STAGED_DIFF:
            observed.update(
                added_lines=self.added_lines, removed_lines=self.removed_lines,
                deleted_files=self.deleted_files, large_change=self.large_change,
                large_deletion=self.large_deletion,
            )
        elif self.source_kind is SourceKind.SHELL_COMMAND:
            observed.update(
                force_push=self.force_push, history_rewrite=self.history_rewrite,
                permission_signal=self.permission_signal,
            )
        elif self.source_kind in {SourceKind.FILE_WRITE, SourceKind.PULL_REQUEST_CONTENT}:
            observed.update(large_change=self.large_change)
        return observed

    def observation_kwargs(self) -> dict[str, Any]:
        """Project the trusted ``ConnectorObservation`` fields (O3).

        A truncated scan sets ``files_changed_complete=False`` so uncertainty is never
        treated as fully safe. Only the engine-floor signals that are set are emitted.
        """
        kwargs: dict[str, Any] = {"files_changed_complete": not self.scan_truncated}
        if self.source_kind is SourceKind.PULL_REQUEST_CONTENT:
            kwargs["files_changed"] = self.target_files
        if self.secret_detected:
            kwargs["secrets_detected"] = True
            kwargs["critical"] = True
        if self.permission_signal:
            kwargs["permission_escalation"] = True
        return kwargs

    def to_audit_metadata(self) -> dict[str, Any]:
        """Safe audit metadata (never a secret value / raw content)."""
        return {
            "observer_version": self.observer_version,
            "facts_source": self.facts_source,
            "source_kind": self.source_kind.value,
            "active_analyzers": list(ACTIVE_ANALYZERS),
            "files_changed": self.files_changed,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "deleted_files": self.deleted_files,
            "sensitive_path_count": len(self.sensitive_paths),
            "secret_detected": self.secret_detected,
            "secret_types": list(self.secret_types),
            "history_rewrite": self.history_rewrite,
            "force_push": self.force_push,
            "permission_signal": self.permission_signal,
            "scan_truncated": self.scan_truncated,
            "scan_stop_reason": self.scan_stop_reason,
            _DIGEST_KEY[self.source_kind.value]: self.content_digest,
        }
