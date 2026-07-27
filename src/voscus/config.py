"""Runtime configuration for Voscus Core."""

import os
from pathlib import Path


def _int_from_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    return int(raw)


def _bool_from_env(name: str, default: bool) -> bool:
    """Parse a boolean env var, raising ValueError on an unrecognised value.

    Accepts (case-insensitively) 1/true/yes/on and 0/false/no/off. Absent ->
    default. Fails loudly at import for anything else, matching _int_from_env.
    """
    raw = os.getenv(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(
        f"Invalid boolean for {name}={raw!r}; expected one of "
        f"1/0/true/false/yes/no/on/off"
    )


def _parse_agent_keys(raw: str) -> dict[str, str]:
    """Parse 'agent_id=api_key,...' env string into {api_key: agent_id} dict."""
    result: dict[str, str] = {}
    if not raw.strip():
        return result
    for pair in raw.split(","):
        pair = pair.strip()
        if "=" not in pair:
            raise ValueError(
                f"Invalid VOSCUS_AGENT_KEYS entry {pair!r}; expected agent_id=api_key"
            )
        agent_id, _, api_key = pair.partition("=")
        agent_id = agent_id.strip()
        api_key = api_key.strip()
        if not agent_id:
            raise ValueError("Invalid VOSCUS_AGENT_KEYS entry: agent_id must not be empty")
        if not api_key:
            raise ValueError("Invalid VOSCUS_AGENT_KEYS entry: api_key must not be empty")
        result[api_key] = agent_id
    return result


class Config:
    """Default Flask configuration."""

    VOSCUS_ENV = os.getenv("VOSCUS_ENV", "local")
    VOSCUS_ADMIN_KEY = os.getenv("VOSCUS_ADMIN_KEY")
    VOSCUS_AGENT_KEYS: dict[str, str] = _parse_agent_keys(
        os.getenv("VOSCUS_AGENT_KEYS", "")
    )
    VOSCUS_POLICY_PATH = os.getenv("VOSCUS_POLICY_PATH", str(Path("policies/default.yaml")))
    # No default: absent means GitHub webhook verification is unavailable. The
    # verifier is constructed from this validated config at the composition root.
    VOSCUS_GITHUB_WEBHOOK_SECRET = os.getenv("VOSCUS_GITHUB_WEBHOOK_SECRET")
    VOSCUS_DB_PATH = os.getenv("VOSCUS_DB_PATH", "data/voscus.db")
    MAX_CONTENT_LENGTH = _int_from_env("VOSCUS_MAX_CONTENT_LENGTH", 1_048_576)
    VOSCUS_WORKERS: int = _int_from_env("VOSCUS_WORKERS", 1)
    JSON_SORT_KEYS = False

    # --- Guarded filesystem capability (optional Phase-5 in-process feature) ---
    # Absent VOSCUS_WORKSPACE_ROOT means the guarded filesystem capability is
    # unavailable; constructing GuardedFilesystem then fails closed with a typed
    # capability_unavailable error. Voscus Core still starts normally without it.
    VOSCUS_WORKSPACE_ROOT = os.getenv("VOSCUS_WORKSPACE_ROOT")
    VOSCUS_FILES_POLICY_PATH = os.getenv(
        "VOSCUS_FILES_POLICY_PATH", str(Path("policies/filesystem.yaml"))
    )
    VOSCUS_FILES_MAX_READ_BYTES: int = _int_from_env(
        "VOSCUS_FILES_MAX_READ_BYTES", 10_485_760  # 10 MiB
    )
    VOSCUS_FILES_MAX_WRITE_BYTES: int = _int_from_env(
        "VOSCUS_FILES_MAX_WRITE_BYTES", 10_485_760  # 10 MiB
    )
    VOSCUS_FILES_MAX_HASH_BYTES: int = _int_from_env(
        "VOSCUS_FILES_MAX_HASH_BYTES", 104_857_600  # 100 MiB
    )
    VOSCUS_FILES_MAX_IMPACT_ENTRIES: int = _int_from_env(
        "VOSCUS_FILES_MAX_IMPACT_ENTRIES", 10_000
    )
    VOSCUS_FILES_ALLOW_SYMLINKS: bool = _bool_from_env(
        "VOSCUS_FILES_ALLOW_SYMLINKS", False  # reserved; symlinks are rejected in Phase 1
    )
    VOSCUS_FILES_BACKUP_ENABLED: bool = _bool_from_env(
        "VOSCUS_FILES_BACKUP_ENABLED", True
    )
    VOSCUS_FILES_QUARANTINE_ENABLED: bool = _bool_from_env(
        "VOSCUS_FILES_QUARANTINE_ENABLED", True
    )
    VOSCUS_FILES_PROTECTED_PATHS = os.getenv("VOSCUS_FILES_PROTECTED_PATHS", "")
    VOSCUS_FILES_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_FILES_CAPABILITY_TTL_SECONDS", 300  # 5 minutes
    )
    VOSCUS_FILES_MAX_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_FILES_MAX_CAPABILITY_TTL_SECONDS", 1800  # 30 minutes
    )
