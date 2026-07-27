"""Validated, lazily-constructed configuration for the guarded filesystem.

``GuardedFilesystemConfig`` is built explicitly when the capability is enabled
(never at Voscus import time). Constructing it without a valid workspace root
fails closed with ``CapabilityUnavailableError`` so Voscus Core can start without
the optional capability while any attempt to *use* it is rejected (D13/R15).

The ``.voscus`` state root and its backup/quarantine subdirectories are only
*derived* here — they are created lazily by the executor as trusted internal
infrastructure, never during side-effect-free preflight (D12/R12).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from voscus.config import Config
from voscus.guarded_files.errors import CapabilityUnavailableError

__all__ = ["GuardedFilesystemConfig", "VOSCUS_STATE_DIRNAME"]

# The protected Voscus state directory (backups + quarantine) at the workspace
# root. Any agent-facing filesystem action targeting it is a structural block.
VOSCUS_STATE_DIRNAME = ".voscus"
_BACKUPS_SUBDIR = "backups"
_QUARANTINE_SUBDIR = "quarantine"


def _clamp(value: int, low: int, high: int) -> int:
    """Clamp value into [low, high]; high is treated as the ceiling."""
    return max(low, min(value, high))


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GuardedFilesystemConfig:
    """Resolved, validated configuration for one guarded filesystem workspace.

    ``workspace_root`` is an absolute, symlink-resolved directory. All limits are
    positive integers. Backup/quarantine roots are derived under the protected
    ``.voscus`` state directory inside the workspace.
    """

    workspace_root: Path
    policy_path: Path
    max_read_bytes: int
    max_write_bytes: int
    max_hash_bytes: int
    max_impact_entries: int
    allow_symlinks: bool
    backup_enabled: bool
    quarantine_enabled: bool
    protected_paths: tuple[str, ...]
    default_capability_ttl_seconds: int
    max_capability_ttl_seconds: int
    state_root: Path = field(init=False)
    backup_root: Path = field(init=False)
    quarantine_root: Path = field(init=False)

    def __post_init__(self) -> None:
        # Symlink support is not implemented in Phase 1 regardless of the flag.
        if self.allow_symlinks:
            raise CapabilityUnavailableError(
                detail="VOSCUS_FILES_ALLOW_SYMLINKS is reserved; symlinks are "
                "rejected in this phase"
            )
        for name in (
            "max_read_bytes",
            "max_write_bytes",
            "max_hash_bytes",
            "max_impact_entries",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise CapabilityUnavailableError(
                    detail=f"{name} must be a positive integer, got {value!r}"
                )
        if self.max_capability_ttl_seconds < 1:
            raise CapabilityUnavailableError(
                detail="max_capability_ttl_seconds must be a positive integer"
            )
        object.__setattr__(
            self,
            "default_capability_ttl_seconds",
            _clamp(self.default_capability_ttl_seconds, 1, self.max_capability_ttl_seconds),
        )
        state_root = self.workspace_root / VOSCUS_STATE_DIRNAME
        object.__setattr__(self, "state_root", state_root)
        object.__setattr__(self, "backup_root", state_root / _BACKUPS_SUBDIR)
        object.__setattr__(self, "quarantine_root", state_root / _QUARANTINE_SUBDIR)

    @classmethod
    def from_config(cls, config: type[Config] = Config) -> "GuardedFilesystemConfig":
        """Build from the Voscus ``Config`` class, failing closed if unconfigured.

        Raises ``CapabilityUnavailableError`` when ``VOSCUS_WORKSPACE_ROOT`` is
        unset or does not resolve to an existing directory.
        """
        raw_root = getattr(config, "VOSCUS_WORKSPACE_ROOT", None)
        if not raw_root or not str(raw_root).strip():
            raise CapabilityUnavailableError(
                detail="VOSCUS_WORKSPACE_ROOT is not configured"
            )
        workspace_root = cls._resolve_workspace_root(str(raw_root))
        protected = tuple(
            p.strip()
            for p in str(getattr(config, "VOSCUS_FILES_PROTECTED_PATHS", "")).split(",")
            if p.strip()
        )
        return cls(
            workspace_root=workspace_root,
            policy_path=Path(getattr(config, "VOSCUS_FILES_POLICY_PATH")),
            max_read_bytes=int(getattr(config, "VOSCUS_FILES_MAX_READ_BYTES")),
            max_write_bytes=int(getattr(config, "VOSCUS_FILES_MAX_WRITE_BYTES")),
            max_hash_bytes=int(getattr(config, "VOSCUS_FILES_MAX_HASH_BYTES")),
            max_impact_entries=int(getattr(config, "VOSCUS_FILES_MAX_IMPACT_ENTRIES")),
            allow_symlinks=bool(getattr(config, "VOSCUS_FILES_ALLOW_SYMLINKS")),
            backup_enabled=bool(getattr(config, "VOSCUS_FILES_BACKUP_ENABLED")),
            quarantine_enabled=bool(getattr(config, "VOSCUS_FILES_QUARANTINE_ENABLED")),
            protected_paths=protected,
            default_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_FILES_CAPABILITY_TTL_SECONDS")
            ),
            max_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_FILES_MAX_CAPABILITY_TTL_SECONDS")
            ),
        )

    @classmethod
    def for_workspace(
        cls, workspace_root: str | os.PathLike[str], **overrides: object
    ) -> "GuardedFilesystemConfig":
        """Build a config for an explicit workspace (used by tests/embedders).

        Uses conservative defaults matching ``Config``; ``overrides`` may replace
        any field except ``workspace_root``.
        """
        resolved = cls._resolve_workspace_root(str(workspace_root))
        params: dict[str, object] = {
            "workspace_root": resolved,
            "policy_path": Path("policies/filesystem.yaml"),
            "max_read_bytes": 10_485_760,
            "max_write_bytes": 10_485_760,
            "max_hash_bytes": 104_857_600,
            "max_impact_entries": 10_000,
            "allow_symlinks": False,
            "backup_enabled": True,
            "quarantine_enabled": True,
            "protected_paths": (),
            "default_capability_ttl_seconds": 300,
            "max_capability_ttl_seconds": 1800,
        }
        params.update(overrides)
        params["workspace_root"] = resolved
        return cls(**params)  # type: ignore[arg-type]

    @staticmethod
    def _resolve_workspace_root(raw_root: str) -> Path:
        """Resolve, validate, and normalize the workspace root, or fail closed."""
        candidate = Path(raw_root)
        if not candidate.is_absolute():
            raise CapabilityUnavailableError(
                detail="VOSCUS_WORKSPACE_ROOT must be an absolute path"
            )
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise CapabilityUnavailableError(
                detail=f"workspace root cannot be resolved: {type(exc).__name__}"
            ) from exc
        if not resolved.is_dir():
            raise CapabilityUnavailableError(
                detail="workspace root must be an existing directory"
            )
        return resolved
