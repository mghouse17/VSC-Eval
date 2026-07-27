"""Validated, lazily-constructed configuration for the guarded shell capability.

Built explicitly when the capability is enabled (never at Voscus import time).
Fails closed (``CapabilityUnavailableError``) when the workspace root is missing/
invalid, or when no stable, sufficiently strong ``VOSCUS_SHELL_HMAC_KEY`` is
configured (M1) — the HMAC key binds secret env/argv/stdin material and must be
stable across workers/restarts for revalidation. It wraps a
``GuardedFilesystemConfig`` so path/Git/sensitivity assessment is reused verbatim.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from voscus.config import Config
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    CapabilityUnavailableError as _FilesCapabilityUnavailableError,
)
from voscus.guarded_shell.errors import CapabilityUnavailableError

__all__ = ["GuardedShellConfig", "MIN_HMAC_KEY_BYTES"]

MIN_HMAC_KEY_BYTES = 32
_DEFAULT_TEST_HMAC_KEY = b"voscus-shell-test-hmac-key-0123456789"  # >=32 bytes


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(value, high))


def _parse_allowlist(raw: str) -> dict[str, str | None]:
    """Parse 'path[=sha256],...' into {normcased-abspath: lowercased-sha256|None}."""
    result: dict[str, str | None] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        path_part, sep, sha = entry.partition("=")
        canonical = os.path.normcase(os.path.abspath(path_part.strip()))
        result[canonical] = sha.strip().lower() if sep and sha.strip() else None
    return result


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GuardedShellConfig:
    """Resolved, validated configuration for one guarded shell workspace."""

    files_config: GuardedFilesystemConfig
    policy_path: Path
    allowed_executables: dict[str, str | None]
    require_allowlisted: bool
    allow_root: bool
    default_timeout_seconds: int
    max_timeout_seconds: int
    idle_timeout_seconds: int
    max_output_bytes: int
    max_stdin_bytes: int
    env_allowlist: frozenset[str]
    max_hash_bytes: int
    max_drift_entries: int
    default_capability_ttl_seconds: int
    max_capability_ttl_seconds: int
    hmac_key: bytes
    workspace_root: Path = field(init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.hmac_key, bytes) or len(self.hmac_key) < MIN_HMAC_KEY_BYTES:
            raise CapabilityUnavailableError(
                detail=f"VOSCUS_SHELL_HMAC_KEY must be >= {MIN_HMAC_KEY_BYTES} bytes"
            )
        for name in (
            "default_timeout_seconds", "max_timeout_seconds", "idle_timeout_seconds",
            "max_output_bytes", "max_stdin_bytes", "max_hash_bytes",
            "max_drift_entries", "max_capability_ttl_seconds",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise CapabilityUnavailableError(
                    detail=f"{name} must be a positive integer"
                )
        object.__setattr__(self, "workspace_root", self.files_config.workspace_root)
        object.__setattr__(
            self,
            "default_capability_ttl_seconds",
            _clamp(self.default_capability_ttl_seconds, 1, self.max_capability_ttl_seconds),
        )
        object.__setattr__(
            self,
            "default_timeout_seconds",
            _clamp(self.default_timeout_seconds, 1, self.max_timeout_seconds),
        )

    @classmethod
    def from_config(cls, config: type[Config] = Config) -> "GuardedShellConfig":
        """Build from the Voscus ``Config``, failing closed if unconfigured (M1)."""
        try:
            files_config = GuardedFilesystemConfig.from_config(config)
        except _FilesCapabilityUnavailableError as exc:
            raise CapabilityUnavailableError(detail=exc.detail or "workspace unavailable") from exc
        raw_key = getattr(config, "VOSCUS_SHELL_HMAC_KEY", None)
        if not raw_key or not str(raw_key).strip():
            raise CapabilityUnavailableError(
                detail="VOSCUS_SHELL_HMAC_KEY is not configured"
            )
        return cls(
            files_config=files_config,
            policy_path=Path(getattr(config, "VOSCUS_SHELL_POLICY_PATH")),
            allowed_executables=_parse_allowlist(
                str(getattr(config, "VOSCUS_SHELL_ALLOWED_EXECUTABLES", ""))
            ),
            require_allowlisted=bool(getattr(config, "VOSCUS_SHELL_REQUIRE_ALLOWLISTED")),
            allow_root=bool(getattr(config, "VOSCUS_SHELL_ALLOW_ROOT")),
            default_timeout_seconds=int(getattr(config, "VOSCUS_SHELL_DEFAULT_TIMEOUT_SECONDS")),
            max_timeout_seconds=int(getattr(config, "VOSCUS_SHELL_MAX_TIMEOUT_SECONDS")),
            idle_timeout_seconds=int(getattr(config, "VOSCUS_SHELL_IDLE_TIMEOUT_SECONDS")),
            max_output_bytes=int(getattr(config, "VOSCUS_SHELL_MAX_OUTPUT_BYTES")),
            max_stdin_bytes=int(getattr(config, "VOSCUS_SHELL_MAX_STDIN_BYTES")),
            env_allowlist=frozenset(
                n.strip() for n in
                str(getattr(config, "VOSCUS_SHELL_ENV_ALLOWLIST", "")).split(",")
                if n.strip()
            ),
            max_hash_bytes=int(getattr(config, "VOSCUS_SHELL_MAX_HASH_BYTES")),
            max_drift_entries=int(getattr(config, "VOSCUS_SHELL_MAX_DRIFT_ENTRIES")),
            default_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_SHELL_CAPABILITY_TTL_SECONDS")
            ),
            max_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_SHELL_MAX_CAPABILITY_TTL_SECONDS")
            ),
            hmac_key=str(raw_key).encode("utf-8"),
        )

    @classmethod
    def for_workspace(
        cls, workspace_root: str | os.PathLike[str], **overrides: object
    ) -> "GuardedShellConfig":
        """Build a config for an explicit workspace (tests/embedders)."""
        files_config = GuardedFilesystemConfig.for_workspace(str(workspace_root))
        params: dict[str, object] = {
            "files_config": files_config,
            "policy_path": Path("policies/shell.yaml"),
            "allowed_executables": {},
            "require_allowlisted": False,
            "allow_root": True,  # test environments frequently run as root/admin
            "default_timeout_seconds": 30,
            "max_timeout_seconds": 900,
            "idle_timeout_seconds": 120,
            "max_output_bytes": 1_048_576,
            "max_stdin_bytes": 1_048_576,
            "env_allowlist": frozenset(),
            "max_hash_bytes": 104_857_600,
            "max_drift_entries": 10_000,
            "default_capability_ttl_seconds": 300,
            "max_capability_ttl_seconds": 1800,
            "hmac_key": _DEFAULT_TEST_HMAC_KEY,
        }
        params.update(overrides)
        params["files_config"] = files_config
        return cls(**params)  # type: ignore[arg-type]

    def is_allowlisted(self, canonical_path: str, sha256: str | None) -> bool:
        """Return True if the canonical executable path is trusted by the allowlist."""
        key = os.path.normcase(canonical_path)
        if key not in self.allowed_executables:
            return False
        expected = self.allowed_executables[key]
        if expected is None:
            return True
        return sha256 is not None and sha256.lower() == expected

    def is_hash_pinned(self, canonical_path: str) -> bool:
        """Return True if the allowlist entry for this path carries a required hash."""
        return self.allowed_executables.get(os.path.normcase(canonical_path)) is not None
