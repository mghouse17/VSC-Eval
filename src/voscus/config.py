"""Runtime configuration for Voscus Core."""

import os
import re
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

_MAX_SECRET_FILE_BYTES = 65_536
_SHA256_KEY_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# How each secret that carried a value was supplied: "file" (NAME_FILE) or "env"
# (NAME). Populated by ``_secret_from_env`` during class-body evaluation and
# snapshotted into ``Config.VOSCUS_SECRET_PROVENANCE`` at the end of it.
#
# There are deliberately only TWO states. An earlier design also recorded an
# "ambiguous" one for a simultaneous NAME and NAME_FILE, which cannot exist:
# ``_secret_from_env`` raises immediately in that case, so class-body evaluation
# aborts and no record could ever be read. A state recorded after the exception
# that already killed construction would prove nothing.
#
# A secret that is absent is simply absent from this map — it has no provenance,
# because there is no value whose origin could be described. Enforcement treats a
# *required* secret missing from the map as a failure, never as "fine".
_SECRET_PROVENANCE: dict[str, str] = {}


def is_sha256_credential_verifier(value: object) -> bool:
    """Return whether a configured API credential is a canonical verifier."""
    return isinstance(value, str) and _SHA256_KEY_RE.fullmatch(value) is not None


def _validate_configured_key(value: str, *, variable: str) -> str:
    if value.startswith("sha256:") and not is_sha256_credential_verifier(value):
        raise ValueError(f"Invalid {variable} SHA-256 credential verifier")
    return value


def _secret_from_env(name: str) -> str | None:
    """Read one secret from ``NAME`` or an absolute ``NAME_FILE`` path.

    File-backed values keep credentials out of container configuration and
    process environments. A non-empty direct value and file reference are
    ambiguous and therefore rejected. Secret files are bounded regular files;
    symlinks and NUL-bearing values fail closed.
    """
    direct = os.getenv(name)
    file_name = os.getenv(f"{name}_FILE")
    if direct and direct.strip() and file_name and file_name.strip():
        raise ValueError(f"Configure only one of {name} or {name}_FILE")
    if not file_name or not file_name.strip():
        if direct:
            _SECRET_PROVENANCE[name] = "env"
        return direct

    path = Path(file_name.strip())
    if not path.is_absolute():
        raise ValueError(f"{name}_FILE must be an absolute path")
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{name}_FILE must reference a regular non-symlink file")
    if path.stat().st_size > _MAX_SECRET_FILE_BYTES:
        raise ValueError(f"{name}_FILE exceeds the secret size limit")
    try:
        value = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"{name}_FILE could not be read") from exc
    if "\x00" in value:
        raise ValueError(f"{name}_FILE contains an invalid value")
    if value:
        _SECRET_PROVENANCE[name] = "file"
    return value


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
        result[_validate_configured_key(api_key, variable="VOSCUS_AGENT_KEYS")] = agent_id
    return result


def _parse_operator_keys(raw: str) -> dict[str, str]:
    """Parse ``operator_id=credential`` pairs into credential -> identity."""
    result: dict[str, str] = {}
    if not raw.strip():
        return result
    for pair in raw.split(","):
        operator_id, separator, credential = pair.strip().partition("=")
        if not separator or not operator_id.strip() or not credential.strip():
            raise ValueError(
                "Invalid VOSCUS_OPERATOR_KEYS entry; expected operator_id=credential"
            )
        normalized = _validate_configured_key(
            credential.strip(), variable="VOSCUS_OPERATOR_KEYS"
        )
        result[normalized] = operator_id.strip()
    return result


class Config:
    """Default Flask configuration."""

    VOSCUS_ENV = os.getenv("VOSCUS_ENV", "local")
    # ``all`` preserves the local/development monolith. Production containment
    # uses mutually exclusive workspace_executor/provider_gateway roles.
    VOSCUS_SERVICE_ROLE = os.getenv("VOSCUS_SERVICE_ROLE", "all")
    VOSCUS_ADMIN_KEY = _secret_from_env("VOSCUS_ADMIN_KEY")
    VOSCUS_OPERATOR_KEYS: dict[str, str] = _parse_operator_keys(
        _secret_from_env("VOSCUS_OPERATOR_KEYS") or ""
    )
    VOSCUS_AGENT_KEYS: dict[str, str] = _parse_agent_keys(
        _secret_from_env("VOSCUS_AGENT_KEYS") or ""
    )
    VOSCUS_POLICY_PATH = os.getenv("VOSCUS_POLICY_PATH", str(Path("policies/default.yaml")))
    # No default: absent means GitHub webhook verification is unavailable. The
    # verifier is constructed from this validated config at the composition root.
    VOSCUS_GITHUB_WEBHOOK_SECRET = _secret_from_env("VOSCUS_GITHUB_WEBHOOK_SECRET")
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
    VOSCUS_SHELL_HMAC_KEY = _secret_from_env("VOSCUS_SHELL_HMAC_KEY")

    # --- Read-model pagination --------------------------------------------------
    # Signing key for opaque list cursors. No default, and no unsigned fallback:
    # a cursor may carry a pinned `as_of` instant that decides whether an Approval
    # reads as pending or expired, so an editable payload would change domain
    # output rather than merely a scroll position. Unset makes CURSOR-MODE requests
    # fail closed (503); legacy offset pagination is unaffected. Must be stable
    # across restarts and workers, or in-flight cursors stop verifying. >=32 bytes,
    # enforced in voscus.db.cursor.resolve_signing_key. Never emitted.
    VOSCUS_CURSOR_SIGNING_KEY = _secret_from_env("VOSCUS_CURSOR_SIGNING_KEY")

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
    # Network Git is fail-closed twice: the remote name and its effective push
    # URL must both be server-allowlisted. Local/file transports are never
    # enabled from production configuration.
    VOSCUS_GIT_REMOTE_PROTOCOLS = os.getenv(
        "VOSCUS_GIT_REMOTE_PROTOCOLS", "https,ssh"
    )
    VOSCUS_GIT_REMOTE_HOSTS = os.getenv("VOSCUS_GIT_REMOTE_HOSTS", "")
    VOSCUS_GIT_AUTHOR_NAME = os.getenv("VOSCUS_GIT_AUTHOR_NAME", "Voscus Guarded Git")
    VOSCUS_GIT_AUTHOR_EMAIL = os.getenv(
        "VOSCUS_GIT_AUTHOR_EMAIL", "voscus@localhost"
    )
    # The Git transport receives only a path to a read-only Docker secret. The
    # token itself is never loaded into Flask configuration or process argv/env.
    VOSCUS_GIT_HTTPS_TOKEN_FILE = os.getenv("VOSCUS_GIT_HTTPS_TOKEN_FILE")
    VOSCUS_GIT_ASKPASS_EXECUTABLE = os.getenv(
        "VOSCUS_GIT_ASKPASS_EXECUTABLE", "/app/scripts/git_askpass.py"
    )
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
    VOSCUS_GITHUB_TOKEN = _secret_from_env("VOSCUS_GITHUB_TOKEN")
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
    # Trusted injection seam used by tests/embedders. Production create_app
    # composes the gateway only from server-owned token + repository allowlist.
    VOSCUS_GITHUB_GATEWAY = None
    # Server-owned callable for attesting bounded recovery evidence before an
    # operator may resolve UNKNOWN to a terminal outcome. Deliberately has no
    # environment-string form: production composition must inject trusted code.
    VOSCUS_RECOVERY_EVIDENCE_VERIFIER = None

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

    # --- Phase 1 enforcement gate ----------------------------------------------
    # Opt-in. When true, ``create_app`` refuses to start any configuration that is
    # not the supported Phase 1 containment deployment. See
    # docs/phase1-enforcement-contract.md. Ordinary local development leaves this
    # false and is labelled NONCONFORMING — never silently treated as production.
    #
    # ``VOSCUS_ENV`` stays a label and is deliberately NOT consulted: one gate,
    # not two overlapping notions of "is this production".
    VOSCUS_PHASE1_ENFORCEMENT: bool = _bool_from_env("VOSCUS_PHASE1_ENFORCEMENT", False)

    # Snapshot of how each secret above was supplied. Declared LAST in the class
    # body on purpose: every ``_secret_from_env`` call must already have run, or
    # the later ones would be missing from the record.
    #
    # It is a copy behind a read-only proxy, so neither a later import nor one
    # resolved application's configuration can alter another's — which matters
    # because the test suite builds many apps in one process. Subclasses that set
    # secrets directly (as the whole test corpus does) inherit an empty map and
    # are unaffected until they opt into enforcement.
    VOSCUS_SECRET_PROVENANCE: Mapping[str, str] = MappingProxyType(
        dict(_SECRET_PROVENANCE)
    )
