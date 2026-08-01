"""Runtime configuration for Voscus Core."""

import os
from pathlib import Path


def _int_from_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    return int(raw)


def _optional_positive_int_from_env(name: str) -> int | None:
    """Parse an optional positive-int env var; absent -> None (feature disabled).

    Fails loudly at import for a non-integer or non-positive value, matching
    _int_from_env's strictness. Used by opt-in numeric features that must stay
    fully inert when unset.
    """
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    value = int(raw)
    if value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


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
    # --- SQLite concurrency substrate (audit P1-21) -----------------------------
    # Production connections previously set only `PRAGMA foreign_keys = ON`: no
    # WAL, no busy_timeout. That is safe for exactly one writer and unsafe the
    # moment a second process touches the same file, which the reconciler does.
    # WAL lets readers proceed during a write; busy_timeout makes a contended
    # write wait instead of failing instantly. Both are applied by connect_db to
    # EVERY connection, production and test, so the two never diverge.
    VOSCUS_SQLITE_BUSY_TIMEOUT_MS: int = _int_from_env(
        "VOSCUS_SQLITE_BUSY_TIMEOUT_MS", 5_000
    )
    # Bounded application-level retry on SQLITE_BUSY, on top of busy_timeout.
    # Scoped to short, database-only, idempotent transactions — never to a
    # transaction spanning a connector, Git or HTTP side effect.
    VOSCUS_SQLITE_BUSY_MAX_RETRIES: int = _int_from_env(
        "VOSCUS_SQLITE_BUSY_MAX_RETRIES", 5
    )
    VOSCUS_SQLITE_BUSY_RETRY_BASE_MS: int = _int_from_env(
        "VOSCUS_SQLITE_BUSY_RETRY_BASE_MS", 25
    )
    # --- Approval expiration (opt-in) -------------------------------------------
    # Unset (default) => approvals never expire (expires_at stays NULL), preserving
    # today's behavior exactly. A positive int stamps expires_at = created_at + TTL
    # at escalation creation; expiry is then enforced lazily (no background worker).
    VOSCUS_APPROVAL_TTL_SECONDS: int | None = _optional_positive_int_from_env(
        "VOSCUS_APPROVAL_TTL_SECONDS"
    )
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

    # --- Guarded shell capability (optional in-process feature) ---
    # Reuses VOSCUS_WORKSPACE_ROOT. Unset workspace root ⇒ capability unavailable.
    VOSCUS_SHELL_POLICY_PATH = os.getenv(
        "VOSCUS_SHELL_POLICY_PATH", str(Path("policies/shell.yaml"))
    )
    # Comma-separated allowlist entries: "canonical/path" or "canonical/path=sha256".
    # A basename is only a lookup request, never trust evidence.
    VOSCUS_SHELL_ALLOWED_EXECUTABLES = os.getenv("VOSCUS_SHELL_ALLOWED_EXECUTABLES", "")
    VOSCUS_SHELL_REQUIRE_ALLOWLISTED: bool = _bool_from_env(
        "VOSCUS_SHELL_REQUIRE_ALLOWLISTED", False
    )
    VOSCUS_SHELL_ALLOW_ROOT: bool = _bool_from_env("VOSCUS_SHELL_ALLOW_ROOT", False)
    VOSCUS_SHELL_DEFAULT_TIMEOUT_SECONDS: int = _int_from_env(
        "VOSCUS_SHELL_DEFAULT_TIMEOUT_SECONDS", 30
    )
    VOSCUS_SHELL_MAX_TIMEOUT_SECONDS: int = _int_from_env(
        "VOSCUS_SHELL_MAX_TIMEOUT_SECONDS", 900  # 15 minutes
    )
    VOSCUS_SHELL_IDLE_TIMEOUT_SECONDS: int = _int_from_env(
        "VOSCUS_SHELL_IDLE_TIMEOUT_SECONDS", 120
    )
    VOSCUS_SHELL_MAX_OUTPUT_BYTES: int = _int_from_env(
        "VOSCUS_SHELL_MAX_OUTPUT_BYTES", 1_048_576  # 1 MiB retained per stream
    )
    VOSCUS_SHELL_MAX_STDIN_BYTES: int = _int_from_env(
        "VOSCUS_SHELL_MAX_STDIN_BYTES", 1_048_576  # 1 MiB
    )
    # Env var NAMES allowed into the child environment (comma-separated); the
    # child env is built from this allowlist, never inherited wholesale.
    VOSCUS_SHELL_ENV_ALLOWLIST = os.getenv("VOSCUS_SHELL_ENV_ALLOWLIST", "")
    VOSCUS_SHELL_MAX_HASH_BYTES: int = _int_from_env(
        "VOSCUS_SHELL_MAX_HASH_BYTES", 104_857_600  # 100 MiB
    )
    VOSCUS_SHELL_MAX_DRIFT_ENTRIES: int = _int_from_env(
        "VOSCUS_SHELL_MAX_DRIFT_ENTRIES", 10_000
    )
    VOSCUS_SHELL_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_SHELL_CAPABILITY_TTL_SECONDS", 300
    )
    VOSCUS_SHELL_MAX_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_SHELL_MAX_CAPABILITY_TTL_SECONDS", 1800
    )
    # Server key for secret HMAC binding. No default: when guarded shell is
    # enabled and secret bindings may be processed, a stable >=32-byte key is
    # required or GuardedShellConfig init fails closed. Never emitted.
    VOSCUS_SHELL_HMAC_KEY = os.getenv("VOSCUS_SHELL_HMAC_KEY")

    # --- Guarded git capability -------------------------------------------------
    # Reuses VOSCUS_WORKSPACE_ROOT. Unset workspace root => capability unavailable.
    VOSCUS_GIT_POLICY_PATH = os.getenv(
        "VOSCUS_GIT_POLICY_PATH", str(Path("policies/git.yaml"))
    )
    # Comma-separated canonical protected refs (glob-matched), e.g.
    # "refs/heads/main,refs/heads/release/*".
    VOSCUS_GIT_PROTECTED_BRANCHES = os.getenv(
        "VOSCUS_GIT_PROTECTED_BRANCHES", "refs/heads/main,refs/heads/master"
    )
    # Comma-separated allowlist of remote NAMES a push may target (never raw URLs).
    VOSCUS_GIT_REMOTE_NAMES = os.getenv("VOSCUS_GIT_REMOTE_NAMES", "origin")
    VOSCUS_GIT_LS_REMOTE_TIMEOUT_SECONDS: int = _int_from_env(
        "VOSCUS_GIT_LS_REMOTE_TIMEOUT_SECONDS", 15
    )
    VOSCUS_GIT_COMMAND_TIMEOUT_SECONDS: int = _int_from_env(
        "VOSCUS_GIT_COMMAND_TIMEOUT_SECONDS", 120
    )
    VOSCUS_GIT_MAX_OUTPUT_BYTES: int = _int_from_env(
        "VOSCUS_GIT_MAX_OUTPUT_BYTES", 1_048_576  # 1 MiB retained per stream
    )
    VOSCUS_GIT_LARGE_COMMIT_FILES: int = _int_from_env(
        "VOSCUS_GIT_LARGE_COMMIT_FILES", 100
    )
    VOSCUS_GIT_LARGE_PUSH_COMMITS: int = _int_from_env(
        "VOSCUS_GIT_LARGE_PUSH_COMMITS", 50
    )
    VOSCUS_GIT_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_GIT_CAPABILITY_TTL_SECONDS", 300  # 5 minutes
    )
    VOSCUS_GIT_MAX_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_GIT_MAX_CAPABILITY_TTL_SECONDS", 1800  # 30 minutes
    )

    # --- GitHub gateway (optional outbound credential boundary) -----------------
    # The gateway is the sole holder of the GitHub token. No default: absent means
    # the gateway is unavailable and GitHubGatewayConfig.from_config fails closed.
    # Never serialized, logged, audited, or returned.
    VOSCUS_GITHUB_TOKEN = os.getenv("VOSCUS_GITHUB_TOKEN")
    VOSCUS_GITHUB_API_BASE = os.getenv("VOSCUS_GITHUB_API_BASE", "https://api.github.com")
    # Comma-separated owner/repository allowlist (the only repositories the gateway
    # may operate on).
    VOSCUS_GITHUB_ALLOWED_REPOSITORIES = os.getenv("VOSCUS_GITHUB_ALLOWED_REPOSITORIES", "")
    VOSCUS_GITHUB_POLICY_PATH = os.getenv(
        "VOSCUS_GITHUB_POLICY_PATH", str(Path("policies/github.yaml"))
    )
    # Comma-separated protected branch names and protected tag glob patterns.
    VOSCUS_GITHUB_PROTECTED_BRANCHES = os.getenv(
        "VOSCUS_GITHUB_PROTECTED_BRANCHES", "main,master"
    )
    VOSCUS_GITHUB_PROTECTED_TAGS = os.getenv("VOSCUS_GITHUB_PROTECTED_TAGS", "v*")
    # Comma-separated allowlist of workflow file names/ids that may be dispatched.
    VOSCUS_GITHUB_ALLOWED_WORKFLOWS = os.getenv("VOSCUS_GITHUB_ALLOWED_WORKFLOWS", "")
    VOSCUS_GITHUB_TIMEOUT_SECONDS: int = _int_from_env("VOSCUS_GITHUB_TIMEOUT_SECONDS", 30)
    VOSCUS_GITHUB_MAX_RESPONSE_BYTES: int = _int_from_env(
        "VOSCUS_GITHUB_MAX_RESPONSE_BYTES", 10_485_760  # 10 MiB
    )
    VOSCUS_GITHUB_MAX_CONTENT_BYTES: int = _int_from_env(
        "VOSCUS_GITHUB_MAX_CONTENT_BYTES", 1_048_576  # 1 MiB of repository content
    )
    VOSCUS_GITHUB_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_GITHUB_CAPABILITY_TTL_SECONDS", 300  # 5 minutes
    )
    VOSCUS_GITHUB_MAX_CAPABILITY_TTL_SECONDS: int = _int_from_env(
        "VOSCUS_GITHUB_MAX_CAPABILITY_TTL_SECONDS", 1800  # 30 minutes
    )

    # --- Trusted content observers (bounded pre-execution content inspection) ---
    # Scan bounds (fail closed on any limit hit) + magnitude thresholds. The
    # high-entropy heuristic is OFF by default (explicit patterns are always on).
    VOSCUS_OBSERVER_MAX_FILES: int = _int_from_env("VOSCUS_OBSERVER_MAX_FILES", 1000)
    VOSCUS_OBSERVER_MAX_BYTES_PER_FILE: int = _int_from_env(
        "VOSCUS_OBSERVER_MAX_BYTES_PER_FILE", 1_048_576  # 1 MiB
    )
    VOSCUS_OBSERVER_MAX_TOTAL_BYTES: int = _int_from_env(
        "VOSCUS_OBSERVER_MAX_TOTAL_BYTES", 5_242_880  # 5 MiB
    )
    VOSCUS_OBSERVER_MAX_DIFF_LINES: int = _int_from_env(
        "VOSCUS_OBSERVER_MAX_DIFF_LINES", 50_000
    )
    VOSCUS_OBSERVER_MAX_MATCHES: int = _int_from_env("VOSCUS_OBSERVER_MAX_MATCHES", 100)
    VOSCUS_OBSERVER_TIMEOUT_MS: int = _int_from_env("VOSCUS_OBSERVER_TIMEOUT_MS", 2000)
    VOSCUS_OBSERVER_ENABLE_ENTROPY: bool = _bool_from_env(
        "VOSCUS_OBSERVER_ENABLE_ENTROPY", False
    )
    VOSCUS_OBSERVER_LARGE_CHANGE_LINES: int = _int_from_env(
        "VOSCUS_OBSERVER_LARGE_CHANGE_LINES", 500
    )
    VOSCUS_OBSERVER_LARGE_DELETION_LINES: int = _int_from_env(
        "VOSCUS_OBSERVER_LARGE_DELETION_LINES", 100
    )
