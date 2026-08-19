"""Executable boundary proof for the contained agent image.

The probe succeeds only when an authenticated typed SDK workload reaches the
broker while direct workspace, database, provider-credential, Git,
root-filesystem, backend, and internet authority are absent.

Negative authority alone proves the agent cannot act outside Voscus. It does not
prove the mediated path actually works -- a broker that rejected everything would
satisfy every check above. The probe therefore also performs ONE harmless typed
filesystem mutation through the broker and reports the identifiers it was given.
The agent deliberately does not assert its own lineage: it has no database, no
workspace, and no way to observe the effect. Verifying that the bytes landed and
that Action -> Decision -> Execution -> audit exists is the trusted side's job,
in ``tests/test_containment_boundary.py``.

The mutation is two-phase because the governed path escalates: the first run
reports the pending approval and stops, an operator credential resolves it out of
band, and a second run carries the approval id. That is the real contract, not a
detour around it.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import urllib.request
from pathlib import Path

# The bytes each governed write carries. The trusted side checks for the
# approved content specifically, so a test that saw only the create would fail.
CREATED_CONTENT = b"brokered-by-voscus"
APPROVED_CONTENT = b"brokered-by-voscus-approved"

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


def _phase() -> str:
    """Which half of the two-phase brokered mutation this invocation is."""
    return "approved" if os.environ.get("VOSCUS_CONTAINMENT_APPROVAL_ID", "").strip() else "initial"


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
        # Keyed by PHASE, not by a single constant. The probe now runs twice --
        # once before the operator approval and once after -- and a single fixed
        # key would replay the first run's session, which is COMPLETED by then,
        # so the ACTIVE round-trip below would fail on a replay rather than on a
        # real defect. Each phase is still idempotent within itself.
        session = client.start_session(
            agent_name="containment-probe",
            metadata={"proof": "docker-boundary"},
            idempotency_key=f"containment-session-{_phase()}-v1",
        )
        fetched = client.sessions.get(session.session_id)
        if fetched.session_id != session.session_id or fetched.status is not SessionStatus.ACTIVE:
            raise RuntimeError("authenticated SDK session read did not round-trip")
        ended = client.complete_session(
            fetched,
            status=SessionStatus.COMPLETED,
            idempotency_key=f"containment-session-complete-{_phase()}-v1",
        )
        if ended.status is not SessionStatus.COMPLETED:
            raise RuntimeError("authenticated SDK session did not complete")


def _brokered_mutation() -> dict[str, str]:
    """Perform two governed filesystem writes and report what the broker returned.

    This is the positive half of the containment claim. Every other check here
    asserts an absence, and a broker that refused all work would pass them all.

    TWO writes, because the policy grades them differently and both gradings are
    worth proving:

    * a create, which the filesystem policy resolves to WARN and applies
      immediately -- the mediated path working end to end with no human in it;
    * an overwrite of that same file, which ``fs-approval-overwrite`` escalates.
      The first run reports the pending approval and stops, an operator
      credential resolves it out of band, and a second run carries the approval
      id. That is the real contract, not a detour around it.

    Both use FIXED idempotency keys, so the second run replays the create rather
    than performing it again -- which is PR1's guarantee, exercised here rather
    than merely asserted elsewhere.
    """
    from voscus_sdk.exceptions import (  # pylint: disable=import-outside-toplevel
        VoscusApprovalPendingError,
    )
    from voscus_sdk.models.guarded import (  # pylint: disable=import-outside-toplevel
        FilesystemWrite,
    )

    relative_path = os.environ.get(
        "VOSCUS_CONTAINMENT_WRITE_PATH", "containment-brokered-proof.txt"
    ).strip()
    approval_id = os.environ.get("VOSCUS_CONTAINMENT_APPROVAL_ID", "").strip() or None

    with _client() as client:
        created = client.filesystem.execute(
            FilesystemWrite(path=relative_path, content=CREATED_CONTENT),
            idempotency_key="containment-brokered-create-v1",
        )
        report = {
            "brokered_create": "applied",
            "create_decision": created.decision,
            "create_operation_id": created.operation_id,
            "path": relative_path,
        }
        try:
            overwritten = client.filesystem.execute(
                FilesystemWrite(
                    path=relative_path, content=APPROVED_CONTENT,
                    overwrite=True, approval_id=approval_id,
                ),
                idempotency_key="containment-brokered-overwrite-v1",
            )
        except VoscusApprovalPendingError as pending:
            report["brokered_overwrite"] = "approval_pending"
            report["approval_id"] = pending.approval_id or ""
            return report
    report["brokered_overwrite"] = "applied"
    report["overwrite_decision"] = overwritten.decision
    report["overwrite_operation_id"] = overwritten.operation_id
    # Echoed on BOTH phases. The pending phase reports the approval it is waiting
    # on; without the same id here, nothing downstream could establish that the
    # applied overwrite is the one that approval authorized.
    report["approval_id"] = approval_id or ""
    return report


def _client():
    from voscus_sdk import VoscusClient  # pylint: disable=import-outside-toplevel

    base = os.environ.get("VOSCUS_API_URL", "").rstrip("/")
    project = os.environ.get("VOSCUS_PROJECT_ID", "").strip()
    api_key = Path(os.environ["VOSCUS_AGENT_API_KEY_FILE"]).read_text(
        encoding="utf-8"
    ).strip()
    if not api_key or not project or not base:
        raise RuntimeError("agent SDK identity or project scope is unavailable")
    return VoscusClient(
        api_key=api_key, base_url=base, default_project_id=project, max_retries=0,
    )


def main() -> None:
    _assert_credential_isolation()
    _assert_read_only_root()
    _assert_isolated_scratch()
    _assert_no_git()
    _assert_no_provider_egress()
    _assert_no_backend_bypass()
    _assert_broker_reachable()
    _assert_authenticated_sdk_workload()
    report = {
        "authenticated_sdk_workload": "verified",
        "broker": "reachable",
        "containment": "verified",
    }
    report.update(_brokered_mutation())
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
