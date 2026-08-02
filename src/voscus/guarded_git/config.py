"""Validated, lazily-constructed configuration for the guarded git capability.

Built explicitly when the capability is enabled (never at Voscus import time).
Fails closed (``CapabilityUnavailableError``) when the workspace root is missing/
invalid. Wraps a ``GuardedFilesystemConfig`` so workspace containment, path and
sensitivity assessment are reused verbatim. Git handles no secrets/arbitrary env,
so there is no HMAC key or env allowlist.
"""

from __future__ import annotations

import fnmatch
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from voscus.config import Config
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    CapabilityUnavailableError as _FilesCapabilityUnavailableError,
)
from voscus.guarded_git.errors import CapabilityUnavailableError

__all__ = ["GuardedGitConfig"]

_HEADS_PREFIX = "refs/heads/"


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(value, high))


def _split_csv(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in str(raw).split(",") if item.strip())


def canonicalize_ref(ref: str) -> str:
    """Return the canonical ``refs/...`` form of a ref/branch name.

    A bare branch name becomes ``refs/heads/<name>``; an already-canonical
    ``refs/...`` value is returned unchanged. Protected-branch matching and remote
    inspection always operate on this canonical form (never short names).
    """
    ref = ref.strip()
    if ref.startswith("refs/"):
        return ref
    return f"{_HEADS_PREFIX}{ref}"


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GuardedGitConfig:
    """Resolved, validated configuration for one guarded git workspace."""

    files_config: GuardedFilesystemConfig
    policy_path: Path
    protected_branches: tuple[str, ...]
    remote_names: frozenset[str]
    remote_protocols: frozenset[str]
    remote_hosts: frozenset[str]
    allow_local_remotes: bool
    author_name: str
    author_email: str
    git_executable: str
    ls_remote_timeout_seconds: int
    command_timeout_seconds: int
    max_output_bytes: int
    large_commit_files: int
    large_push_commits: int
    default_capability_ttl_seconds: int
    max_capability_ttl_seconds: int
    https_token_file: Path | None = None
    askpass_executable: Path | None = None
    workspace_root: Path = field(init=False)

    def __post_init__(self) -> None:
        for name in (
            "ls_remote_timeout_seconds", "command_timeout_seconds", "max_output_bytes",
            "large_commit_files", "large_push_commits", "max_capability_ttl_seconds",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise CapabilityUnavailableError(detail=f"{name} must be a positive integer")
        object.__setattr__(self, "workspace_root", self.files_config.workspace_root)
        object.__setattr__(
            self, "protected_branches",
            tuple(canonicalize_ref(b) for b in self.protected_branches),
        )
        object.__setattr__(
            self, "default_capability_ttl_seconds",
            _clamp(self.default_capability_ttl_seconds, 1, self.max_capability_ttl_seconds),
        )
        if not self.remote_protocols:
            raise CapabilityUnavailableError(
                detail="at least one Git remote protocol must be configured"
            )
        if not self.author_name.strip() or not self.author_email.strip():
            raise CapabilityUnavailableError(
                detail="Git author name and email must be configured"
            )
        if any(char in self.author_name + self.author_email for char in "\r\n\x00"):
            raise CapabilityUnavailableError(detail="Git author identity is invalid")
        self._validate_https_credential_files()

    def _validate_https_credential_files(self) -> None:
        if self.https_token_file is None:
            return
        if self.askpass_executable is None:
            raise CapabilityUnavailableError(detail="Git askpass executable is required")
        for label, path in (
            ("HTTPS token", self.https_token_file),
            ("askpass executable", self.askpass_executable),
        ):
            if not path.is_absolute() or path.is_symlink() or not path.is_file():
                raise CapabilityUnavailableError(
                    detail=f"Git {label} path must be an absolute regular non-symlink file"
                )
        if self.https_token_file.stat().st_size > 65_536:
            raise CapabilityUnavailableError(detail="Git HTTPS token file is oversized")

    @classmethod
    def from_config(cls, config: type[Config] = Config) -> "GuardedGitConfig":
        """Build from the Voscus ``Config``, failing closed if unconfigured."""
        try:
            files_config = GuardedFilesystemConfig.from_config(config)
        except _FilesCapabilityUnavailableError as exc:
            raise CapabilityUnavailableError(
                detail=exc.detail or "workspace unavailable"
            ) from exc
        return cls(
            files_config=files_config,
            policy_path=Path(getattr(config, "VOSCUS_GIT_POLICY_PATH")),
            protected_branches=_split_csv(getattr(config, "VOSCUS_GIT_PROTECTED_BRANCHES", "")),
            remote_names=frozenset(_split_csv(getattr(config, "VOSCUS_GIT_REMOTE_NAMES", ""))),
            remote_protocols=frozenset(
                item.lower() for item in _split_csv(
                    getattr(config, "VOSCUS_GIT_REMOTE_PROTOCOLS", "")
                )
            ),
            remote_hosts=frozenset(
                item.lower() for item in _split_csv(
                    getattr(config, "VOSCUS_GIT_REMOTE_HOSTS", "")
                )
            ),
            allow_local_remotes=False,
            author_name=str(getattr(config, "VOSCUS_GIT_AUTHOR_NAME")),
            author_email=str(getattr(config, "VOSCUS_GIT_AUTHOR_EMAIL")),
            git_executable=_resolve_git_executable(),
            ls_remote_timeout_seconds=int(getattr(config, "VOSCUS_GIT_LS_REMOTE_TIMEOUT_SECONDS")),
            command_timeout_seconds=int(getattr(config, "VOSCUS_GIT_COMMAND_TIMEOUT_SECONDS")),
            max_output_bytes=int(getattr(config, "VOSCUS_GIT_MAX_OUTPUT_BYTES")),
            large_commit_files=int(getattr(config, "VOSCUS_GIT_LARGE_COMMIT_FILES")),
            large_push_commits=int(getattr(config, "VOSCUS_GIT_LARGE_PUSH_COMMITS")),
            default_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_GIT_CAPABILITY_TTL_SECONDS")
            ),
            max_capability_ttl_seconds=int(
                getattr(config, "VOSCUS_GIT_MAX_CAPABILITY_TTL_SECONDS")
            ),
            https_token_file=(
                Path(value) if (value := getattr(
                    config, "VOSCUS_GIT_HTTPS_TOKEN_FILE", None
                )) else None
            ),
            askpass_executable=(
                Path(value) if (value := getattr(
                    config, "VOSCUS_GIT_ASKPASS_EXECUTABLE", None
                )) else None
            ),
        )

    @classmethod
    def for_workspace(
        cls, workspace_root: str | os.PathLike[str], **overrides: object
    ) -> "GuardedGitConfig":
        """Build a config for an explicit workspace (tests/embedders)."""
        files_config = GuardedFilesystemConfig.for_workspace(str(workspace_root))
        params: dict[str, object] = {
            "files_config": files_config,
            "policy_path": Path("policies/git.yaml"),
            "protected_branches": ("refs/heads/main", "refs/heads/master"),
            "remote_names": frozenset({"origin"}),
            "remote_protocols": frozenset({"https", "ssh"}),
            "remote_hosts": frozenset(),
            # Explicit test/embedder constructor only. Production from_config
            # always refuses local/file transports.
            "allow_local_remotes": True,
            "author_name": "Voscus Guarded Git",
            "author_email": "voscus@localhost",
            "git_executable": _resolve_git_executable(),
            "ls_remote_timeout_seconds": 15,
            "command_timeout_seconds": 120,
            "max_output_bytes": 1_048_576,
            "large_commit_files": 100,
            "large_push_commits": 50,
            "default_capability_ttl_seconds": 300,
            "max_capability_ttl_seconds": 1800,
            "https_token_file": None,
            "askpass_executable": None,
        }
        params.update(overrides)
        params["files_config"] = files_config
        return cls(**params)  # type: ignore[arg-type]

    def is_protected_ref(self, canonical_ref: str) -> bool:
        """True if a canonical destination ref matches a protected-branch glob."""
        return any(fnmatch.fnmatch(canonical_ref, pattern) for pattern in self.protected_branches)

    def is_remote_allowed(self, remote_name: str) -> bool:
        """True if the remote NAME is in the configured allowlist."""
        return remote_name in self.remote_names


def _resolve_git_executable() -> str:
    """Resolve the fixed, trusted git binary path (falls back to the name)."""
    return shutil.which("git") or "git"
