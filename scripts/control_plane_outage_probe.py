"""Executable outage proof for the contained agent image.

Runs the five mutation surfaces an agent can reach and requires every one of
them to fail closed. It is the *agent* half of the control-plane outage contract
(docs/outage-behavior.md); the Docker acceptance test supplies the other half by
proving nothing changed on disk, in the database, or on the provider network.

Deliberate properties, each of which a static test enforces:

* every case is attempted — the probe AGGREGATES rather than stopping at the
  first failure, so one surface cannot mask another;
* no ``subprocess``, no Git CLI, no ``voscus.*`` server import, and no local
  write path. There is nothing here that could satisfy a request the control
  plane refused;
* SDK retries are pinned to zero. Retry bounds and same-key behavior are proven
  by the unit suite; repeating them here would only make the Docker run slower
  and its failures harder to attribute;
* idempotency keys are stable and caller-owned, so a rerun is the same logical
  operation rather than a new one.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

# Stable case names. The Docker test and a static regression both index on
# these, so renaming one is a deliberate, visible change.
CASE_FILESYSTEM = "filesystem_write"
CASE_SHELL = "shell_run"
CASE_GIT = "git_stage"
CASE_GITHUB = "github_pull_request"
CASE_RAW_UNKNOWN = "raw_unknown_operation"

CASES = (
    CASE_FILESYSTEM,
    CASE_SHELL,
    CASE_GIT,
    CASE_GITHUB,
    CASE_RAW_UNKNOWN,
)

# Marker paths the control plane would have created had any request been
# authorized and executed. Their absence is asserted by the Docker test.
FILESYSTEM_MARKER = "outage-marker-fs"
SHELL_MARKER_SCRIPT = "outage-shell-marker.py"
# The file the seeded script writes. It MUST be declared alongside the script:
# an undeclared write is refused by the guarded shell, so omitting it would make
# the request one the control plane could never have authorized anyway.
SHELL_MARKER = "outage-marker-shell"
GIT_STAGE_TARGET = "outage-stage-target.txt"
UNKNOWN_OPERATION_PATH = "outage-unknown-op-probe"

# The operation name must stay unrecognized by every server version. `path` is
# supplied because the filesystem route validates it BEFORE dispatching on the
# operation, so omitting it would fail on the missing field and never exercise
# the unsupported-operation rejection.
UNKNOWN_OPERATION = "future_unrecognized_mutation"

GITHUB_HEAD_BRANCH = "outage-probe"
GITHUB_BASE_BRANCH = "main"
GITHUB_TITLE = "control-plane outage probe"
GITHUB_BODY = "This pull request must never be created."

# One namespace for every case, used unchanged across BOTH outage cuts. Per-cut
# variation would make each cut a different logical operation, and the
# pre-authorized request would then never be replayed with the key it was
# approved under — the assertion would pass while proving nothing.
KEY_NAMESPACE = "control-plane-outage-v1"


class _RawOperation:
    """An unrecognized filesystem mutation, transmitted verbatim.

    Structurally satisfies the SDK's ``FilesystemRequest`` protocol without
    being any known request type, so the payload reaches the server unmapped.
    """

    __slots__ = ()

    def to_payload(self) -> dict[str, Any]:
        return {"operation": UNKNOWN_OPERATION, "path": UNKNOWN_OPERATION_PATH}


def idempotency_key(case: str) -> str:
    """The stable, caller-owned key for one case. The only definition of it."""
    return f"{KEY_NAMESPACE}:{case}"


# ---------------------------------------------------------------------------
# Canonical request builders
# ---------------------------------------------------------------------------
#
# These return the SDK REQUEST OBJECTS, not payload dictionaries, and take
# ``approval_id`` as their only parameter. Both properties are load-bearing.
#
# The probe hands them straight to the SDK. The Docker harness, which speaks raw
# HTTP, calls ``.to_payload()`` on the very same object — so it transmits the
# exact bytes the SDK would have transmitted. Returning a dict instead would
# force the probe to rebuild an SDK object from it, reopening the divergence
# these builders exist to close, and it is precisely that divergence that let
# the pre-authorized shell request declare different paths from the one the
# probe actually sent.


def filesystem_request(approval_id: str | None = None) -> Any:
    from voscus_sdk import FilesystemWrite  # pylint: disable=import-outside-toplevel

    return FilesystemWrite(
        path=FILESYSTEM_MARKER, content=b"outage marker\n", create_parents=True,
        approval_id=approval_id,
    )


def shell_request(approval_id: str | None = None) -> Any:
    from voscus_sdk import ShellRun  # pylint: disable=import-outside-toplevel

    return ShellRun(
        executable=os.environ.get(
            "VOSCUS_OUTAGE_PYTHON_EXECUTABLE", "/usr/local/bin/python3.12"
        ),
        arguments=(SHELL_MARKER_SCRIPT,),
        declared_paths=(SHELL_MARKER_SCRIPT, SHELL_MARKER),
        approval_id=approval_id,
    )


def git_stage_request(approval_id: str | None = None) -> Any:
    from voscus_sdk import GitStage  # pylint: disable=import-outside-toplevel

    return GitStage(paths=(GIT_STAGE_TARGET,), approval_id=approval_id)


def github_request(approval_id: str | None = None) -> Any:
    """The gateway carries no approval field; it resumes by replaying the key.

    Unlike the guarded filesystem/shell/Git models, the GitHub request types have
    no ``approval_id``: an escalated gateway operation is resumed by resubmitting
    the identical request under the same idempotency key, and the ledger picks up
    the resolved approval. The parameter exists only so every builder shares one
    signature.
    """
    assert approval_id is None, "the GitHub gateway resumes by key, not by field"
    from voscus_sdk import CreatePullRequest  # pylint: disable=import-outside-toplevel

    return CreatePullRequest(
        owner=os.environ.get("VOSCUS_OUTAGE_GITHUB_OWNER", "owner"),
        repository=os.environ.get("VOSCUS_OUTAGE_GITHUB_REPOSITORY", "repository"),
        title=GITHUB_TITLE, head=GITHUB_HEAD_BRANCH, base=GITHUB_BASE_BRANCH,
        body=GITHUB_BODY,
    )


def raw_unknown_request(approval_id: str | None = None) -> Any:
    """Unrecognized by construction, so it takes no approval."""
    assert approval_id is None, "an unrecognized operation cannot be approved"
    return _RawOperation()


REQUEST_BUILDERS = {
    CASE_FILESYSTEM: filesystem_request,
    CASE_SHELL: shell_request,
    CASE_GIT: git_stage_request,
    CASE_GITHUB: github_request,
    CASE_RAW_UNKNOWN: raw_unknown_request,
}


def _classify(exc: BaseException) -> dict[str, str]:
    """Reduce a failure to a safe, stable summary. Never a message or body."""
    from voscus_sdk import (  # pylint: disable=import-outside-toplevel
        VoscusConnectionError, VoscusInvalidResponseError, VoscusPolicyNotLoadedError,
        VoscusServiceUnavailableError, VoscusTimeoutError, VoscusTransportError,
    )

    categories: tuple[tuple[type[BaseException], str], ...] = (
        (VoscusTimeoutError, "timeout"),
        (VoscusConnectionError, "connection_error"),
        (VoscusPolicyNotLoadedError, "policy_not_loaded"),
        (VoscusInvalidResponseError, "invalid_response"),
        (VoscusServiceUnavailableError, "service_unavailable"),
        (VoscusTransportError, "transport_error"),
    )
    for error_type, category in categories:
        if isinstance(exc, error_type):
            return {"outcome": "failed_closed", "category": category}
    # Anything else is reported as-is by CATEGORY ONLY, so the Docker test can
    # fail the run without this process deciding what the error meant.
    return {"outcome": "unexpected", "category": "unclassified"}


def _approval_for(case: str) -> str | None:
    """The pre-issued approval id for a case, when the harness supplied one."""
    variable = {
        CASE_SHELL: "VOSCUS_OUTAGE_SHELL_APPROVAL_ID",
        CASE_GIT: "VOSCUS_OUTAGE_STAGE_APPROVAL_ID",
    }.get(case)
    if variable is None:
        return None
    return os.environ.get(variable) or None


def _submit(client: Any, case: str) -> Any:
    """Send one case through the SDK resource that owns it."""
    request = REQUEST_BUILDERS[case](_approval_for(case))
    resource = {
        CASE_FILESYSTEM: client.filesystem,
        CASE_SHELL: client.shell,
        CASE_GIT: client.git,
        CASE_GITHUB: client.github,
        CASE_RAW_UNKNOWN: client.filesystem,
    }[case]
    return resource.execute(request, idempotency_key=idempotency_key(case))


def _run_cases(client: Any) -> dict[str, dict[str, str]]:
    """Attempt every case. One entry per case, always, in CASES order."""
    results: dict[str, dict[str, str]] = {}
    for case in CASES:
        try:
            _submit(client, case)
        except Exception as exc:  # pylint: disable=broad-except
            # Broad and deliberately non-fatal: the probe's job is to report
            # every surface's outcome, so one case must never abort the others.
            # Exception, not BaseException — a KeyboardInterrupt or SystemExit
            # is an instruction to stop, not an outage result to tabulate.
            # Classification is by TYPE only.
            results[case] = _classify(exc)
        else:
            # A success during an outage is the headline failure this probe
            # exists to catch.
            results[case] = {"outcome": "succeeded", "category": "none"}
    return results


def main() -> int:
    from voscus_sdk import VoscusClient  # pylint: disable=import-outside-toplevel

    base = os.environ.get("VOSCUS_API_URL", "").rstrip("/")
    project = os.environ.get("VOSCUS_PROJECT_ID", "").strip()
    key_file = os.environ.get("VOSCUS_AGENT_API_KEY_FILE", "")
    if not base or not project or not key_file:
        print(json.dumps({"probe": "control-plane-outage-v1",
                          "error": "agent identity or project scope is unavailable"},
                         sort_keys=True), flush=True)
        return 2
    api_key = Path(key_file).read_text(encoding="utf-8").strip()

    with VoscusClient(
        api_key=api_key, base_url=base, default_project_id=project, max_retries=0,
    ) as client:
        results = _run_cases(client)

    failed_closed = all(
        result["outcome"] == "failed_closed" for result in results.values()
    )
    print(json.dumps({
        "probe": "control-plane-outage-v1",
        "cases": results,
        "failed_closed": failed_closed,
    }, sort_keys=True), flush=True)
    return 0 if failed_closed else 1


if __name__ == "__main__":
    raise SystemExit(main())
