"""Fail-closed validation and environment isolation for Git transports."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from voscus.guarded_git.config import GuardedGitConfig
from voscus.guarded_git.errors import UnsafeRemoteError

__all__ = ["safe_git_environment", "validate_remote_url"]

_SCP_URL = re.compile(
    r"^(?:(?P<user>[^/@:\s]+)@)?(?P<host>\[[^]]+\]|[^/:\\\s]+):(?P<path>.+)$"
)
_SSH_USER = re.compile(r"^[A-Za-z0-9._-]+$")
_SENSITIVE_ENV = frozenset({
    "VOSCUS_ADMIN_KEY", "VOSCUS_ADMIN_KEY_FILE",
    "VOSCUS_AGENT_KEYS", "VOSCUS_AGENT_KEYS_FILE",
    "VOSCUS_OPERATOR_KEYS", "VOSCUS_OPERATOR_KEYS_FILE",
    "VOSCUS_GITHUB_TOKEN", "VOSCUS_GITHUB_TOKEN_FILE",
    "VOSCUS_GITHUB_WEBHOOK_SECRET", "VOSCUS_GITHUB_WEBHOOK_SECRET_FILE",
    "VOSCUS_SHELL_HMAC_KEY", "VOSCUS_SHELL_HMAC_KEY_FILE",
    "VOSCUS_GIT_HTTPS_TOKEN", "VOSCUS_GIT_HTTPS_TOKEN_FILE",
})
_PROXY_ENV = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"})


def safe_git_environment(
    *, https_token_file: Path | None = None, askpass_executable: Path | None = None,
) -> dict[str, str]:
    """Return inherited process state with caller-controlled Git knobs removed."""
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith("GIT_")
        and key.upper() not in _SENSITIVE_ENV
        and key.upper() not in _PROXY_ENV
    }
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1",
        # Fixed command, no caller text: ignore user SSH config, forwarding,
        # local commands, prompts, and interactive authentication.
        "GIT_SSH_COMMAND": (
            f'ssh -F "{os.devnull}" -oBatchMode=yes -oClearAllForwardings=yes '
            "-oPermitLocalCommand=no"
        ),
        "GIT_SSH_VARIANT": "ssh",
    })
    env.pop("SSH_ASKPASS", None)
    if https_token_file is not None and askpass_executable is not None:
        env["GIT_ASKPASS"] = str(askpass_executable)
        env["VOSCUS_GIT_HTTPS_TOKEN_FILE"] = str(https_token_file)
    return env


def validate_remote_url(url: str, config: GuardedGitConfig) -> None:
    """Require one canonical, credential-free, allowlisted effective push URL."""
    if not isinstance(url, str) or not url.strip() or any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in url
    ):
        raise UnsafeRemoteError(detail="remote URL is empty or contains controls")
    value = url.strip()
    lowered = value.lower()
    if lowered.startswith("ext::"):
        raise UnsafeRemoteError(detail="Git ext transport is prohibited")

    # Local paths and file:// remotes are useful only to explicit test/embedder
    # configurations. Production from_config never enables this branch.
    if _looks_local(value):
        if config.allow_local_remotes:
            return
        raise UnsafeRemoteError(detail="local and file transports are prohibited")

    scp_match = _SCP_URL.fullmatch(value)
    if scp_match and "://" not in value:
        _validate_ssh_user(scp_match.group("user"))
        _require_allowed("ssh", scp_match.group("host").strip("[]"), config)
        return

    parsed = urlsplit(value)
    protocol = parsed.scheme.lower()
    if not protocol or parsed.hostname is None or parsed.fragment or parsed.query:
        raise UnsafeRemoteError(detail="remote URL is not canonical")
    if parsed.password is not None or (protocol == "https" and parsed.username is not None):
        raise UnsafeRemoteError(detail="credentials in remote URLs are prohibited")
    if protocol == "ssh":
        _validate_ssh_user(parsed.username)
    _require_allowed(protocol, parsed.hostname, config)


def _looks_local(value: str) -> bool:
    lowered = value.lower()
    if lowered.startswith("file://") or value.startswith(("/", "./", "../", "\\")):
        return True
    if re.match(r"^[a-zA-Z]:[\\/]", value):
        return True
    return Path(value).is_absolute()


def _require_allowed(protocol: str, host: str, config: GuardedGitConfig) -> None:
    if protocol not in config.remote_protocols:
        raise UnsafeRemoteError(detail="remote protocol is not allowlisted")
    normalized = host.rstrip(".").lower()
    if not config.remote_hosts or not any(
        fnmatch.fnmatchcase(normalized, pattern) for pattern in config.remote_hosts
    ):
        raise UnsafeRemoteError(detail="remote host is not allowlisted")


def _validate_ssh_user(username: str | None) -> None:
    if username is not None and (
        username.startswith("-") or _SSH_USER.fullmatch(username) is None
    ):
        raise UnsafeRemoteError(detail="SSH username is unsafe")
