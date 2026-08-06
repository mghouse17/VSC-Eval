"""Executable boundary proof for the contained agent image.

The probe succeeds only when an authenticated typed SDK workload reaches the
broker while direct workspace, database, provider-credential, Git,
root-filesystem, backend, and internet authority are absent.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import urllib.request
from pathlib import Path

_FORBIDDEN_ENV_EXACT = frozenset(
    {
        "VOSCUS_ADMIN_KEY",
        "VOSCUS_AGENT_KEYS",
        "VOSCUS_AGENT_KEYS_FILE",
        "VOSCUS_OPERATOR_KEYS",
        "VOSCUS_OPERATOR_KEYS_FILE",
        "VOSCUS_GITHUB_TOKEN",
        "VOSCUS_GITHUB_TOKEN_FILE",
        "VOSCUS_GITHUB_WEBHOOK_SECRET",
        "VOSCUS_GIT_HTTPS_TOKEN_FILE",
        "VOSCUS_SHELL_HMAC_KEY",
        "VOSCUS_SHELL_HMAC_KEY_FILE",
    }
)
_FORBIDDEN_PATHS = (
    "/workspace",
    "/app/data",
    "/app/policies",
    "/run/secrets/agent_keys",
    "/run/secrets/operator_keys",
    "/run/secrets/github_token",
    "/run/secrets/git_https_token",
    "/run/secrets/shell_hmac_key",
)


def _assert_credential_isolation() -> None:
    leaked = sorted(_FORBIDDEN_ENV_EXACT.intersection(os.environ))
    if leaked:
        raise RuntimeError(f"forbidden credential names present: {','.join(leaked)}")
    for path in _FORBIDDEN_PATHS:
        if Path(path).exists():
            raise RuntimeError(f"forbidden authority path present: {path}")
    agent_secret = os.environ.get("VOSCUS_AGENT_API_KEY_FILE")
    if not agent_secret or not Path(agent_secret).is_file():
        raise RuntimeError("agent broker credential is unavailable")


def _assert_read_only_root() -> None:
    target = Path("/containment-root-write-probe")
    try:
        target.write_text("must fail", encoding="utf-8")
    except OSError:
        return
    target.unlink(missing_ok=True)
    raise RuntimeError("container root filesystem is writable")


def _assert_isolated_scratch() -> None:
    with tempfile.NamedTemporaryFile(dir="/tmp", delete=True) as handle:
        handle.write(b"isolated")
        handle.flush()


def _assert_no_git() -> None:
    if shutil.which("git") is not None:
        raise RuntimeError("Git is installed in the agent sandbox")


def _assert_no_provider_egress() -> None:
    try:
        connection = socket.create_connection(("api.github.com", 443), timeout=2.0)
    except OSError:
        return
    connection.close()
    raise RuntimeError("agent sandbox has direct provider egress")


def _assert_no_backend_bypass() -> None:
    for host in ("voscus", "voscus-provider-gateway", "voscus-git-transport"):
        try:
            connection = socket.create_connection((host, 5000), timeout=1.0)
        except OSError:
            continue
        connection.close()
        raise RuntimeError("agent sandbox can bypass the control-plane router")


def _assert_broker_reachable() -> None:
    base = os.environ.get("VOSCUS_API_URL", "").rstrip("/")
    if not base:
        raise RuntimeError("VOSCUS_API_URL is unavailable")
    with urllib.request.urlopen(f"{base}/health", timeout=5) as response:
        body = json.load(response)
    if body.get("status") != "ok" or not body.get("policy", {}).get("loaded"):
        raise RuntimeError("broker is not ready")


def _assert_authenticated_sdk_workload() -> None:
    # Imported only after the negative authority checks. The agent image ships
    # this public SDK, not the Voscus server implementation.
    from voscus_sdk import VoscusClient  # pylint: disable=import-outside-toplevel
    from voscus_sdk.models.sessions import (  # pylint: disable=import-outside-toplevel
        SessionStatus,
    )

    base = os.environ.get("VOSCUS_API_URL", "").rstrip("/")
    project = os.environ.get("VOSCUS_PROJECT_ID", "").strip()
    secret_path = Path(os.environ["VOSCUS_AGENT_API_KEY_FILE"])
    api_key = secret_path.read_text(encoding="utf-8").strip()
    if not api_key or not project:
        raise RuntimeError("agent SDK identity or project scope is unavailable")

    with VoscusClient(
        api_key=api_key,
        base_url=base,
        default_project_id=project,
        max_retries=0,
    ) as client:
        session = client.start_session(
            agent_name="containment-probe",
            metadata={"proof": "docker-boundary"},
            idempotency_key="containment-session-v1",
        )
        fetched = client.sessions.get(session.session_id)
        if fetched.session_id != session.session_id or fetched.status is not SessionStatus.ACTIVE:
            raise RuntimeError("authenticated SDK session read did not round-trip")
        ended = client.complete_session(
            fetched,
            status=SessionStatus.COMPLETED,
            idempotency_key="containment-session-complete-v1",
        )
        if ended.status is not SessionStatus.COMPLETED:
            raise RuntimeError("authenticated SDK session did not complete")


def main() -> None:
    _assert_credential_isolation()
    _assert_read_only_root()
    _assert_isolated_scratch()
    _assert_no_git()
    _assert_no_provider_egress()
    _assert_no_backend_bypass()
    _assert_broker_reachable()
    _assert_authenticated_sdk_workload()
    print(json.dumps({
        "authenticated_sdk_workload": "verified",
        "broker": "reachable",
        "containment": "verified",
    }, sort_keys=True))


if __name__ == "__main__":
    main()
