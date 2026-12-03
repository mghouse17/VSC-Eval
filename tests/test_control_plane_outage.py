"""Total control-plane outage fails closed and produces zero effects.

Two cut points, against the real containment topology:

* **Cut A — router outage.** ``voscus-router`` is stopped while every trusted
  executor keeps running. The agent must fail on every mutation, and must not be
  able to use the still-live executors as a fallback.
* **Cut B — authoritative backend outage.** The router is alive but ``voscus``,
  ``voscus-provider-gateway`` and ``voscus-git-transport`` are stopped. Only
  service-unavailable outcomes are acceptable: a *connection* error there would
  mean the router itself was unreachable, which is Cut A's condition leaking in.

What makes the zero-effect claims falsifiable is the healthy phase that precedes
them. Every mutation the probe attempts during an outage is first proven to
SUCCEED against a distinct target while the control plane is up — otherwise
"marker absent" would also be satisfied by a request that never could have
worked. Both escalating operations are additionally PRE-AUTHORIZED and left
unexecuted, so recovery can be shown not to run approved work by itself.

``docker compose stop``/``start`` throughout, never ``kill``, ``restart`` or
``up``: nginx resolves its upstream names once at config-parse time, so a
recreated backend would come back on a new address the router never learns.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from uuid import uuid4

import pytest

from scripts import control_plane_outage_probe as probe
from tests.docker_support import (
    RELEASE_IMAGES_FILE,
    release_images_enabled,
    require_docker,
)
from tests.outage_evidence_support import MANIFEST_CODE, durable_state_program

_ROOT = Path(__file__).resolve().parent.parent
_COMPOSE_FILES = ["docker-compose.yml", "docker-compose.containment.yml"]
if release_images_enabled():
    _COMPOSE_FILES.append(RELEASE_IMAGES_FILE)
_COMPOSE_FILES.append("tests/fixtures/docker-compose.outage.yml")
_PROJECT_PREFIX = "voscus-outage-"

_TRUSTED = ("voscus", "voscus-provider-gateway", "voscus-git-transport")
_SINK = "outage-effect-sink"
_ROUTER = "voscus-router"
_AGENT = "voscus-agent-sandbox"

# IMPORTED, never restated. The pre-authorization step and the outage submission
# must be the same governed operation under the same key; duplicating the case
# names, markers or payloads here is exactly how they drifted apart before.
_CASES = probe.CASES

_FS_MARKER = probe.FILESYSTEM_MARKER
_SHELL_MARKER = probe.SHELL_MARKER
_SHELL_SCRIPT = probe.SHELL_MARKER_SCRIPT
_STAGE_TARGET = probe.GIT_STAGE_TARGET
_UNKNOWN_PATH = probe.UNKNOWN_OPERATION_PATH

_POSITIVE_FS = "positive-control-fs"
_POSITIVE_SHELL_MARKER = "positive-control-shell"
_POSITIVE_SHELL_SCRIPT = "positive-control-shell.py"
_POSITIVE_STAGE_TARGET = "positive-control-stage.txt"

_GITHUB_OWNER = "owner"
_GITHUB_REPOSITORY = "repository"

_OPERATOR_ID = "operator"
_OPERATOR_KEY = "operator-test-key"
_AGENT_KEY = "agent-test-key"
# Must match docker-compose.containment.yml VOSCUS_PROJECT_ID for the
# outage profile, and the agent id in the agent_keys secret below.
_PROJECT_KEY = "production-workflow-proof"
_AGENT_ID = "contained-agent"


# ---------------------------------------------------------------------------
# Compose harness
# ---------------------------------------------------------------------------


class _Stack:
    """A uniquely-named Compose project plus the helpers the proof needs."""

    def __init__(self, tmp_path: Path, evidence: Path) -> None:
        self.project = f"{_PROJECT_PREFIX}{uuid4().hex[:8]}"
        self.evidence = evidence
        self.env = self._environment(tmp_path)
        self.files: list[str] = []
        for name in _COMPOSE_FILES:
            self.files.extend(["-f", name])
        self.base = [
            "docker", "compose", *self.files,
            "--profile", "containment", "--profile", "outage",
            "-p", self.project,
        ]

    @staticmethod
    def _environment(tmp_path: Path) -> dict[str, str]:
        secrets = {
            "VOSCUS_AGENT_KEYS_SECRET_FILE":
                "contained-agent=sha256:" + hashlib.sha256(
                    _AGENT_KEY.encode("utf-8")
                ).hexdigest(),
            "VOSCUS_AGENT_API_KEY_SECRET_FILE": _AGENT_KEY,
            "VOSCUS_OPERATOR_KEYS_SECRET_FILE":
                f"{_OPERATOR_ID}=sha256:" + hashlib.sha256(
                    _OPERATOR_KEY.encode("utf-8")
                ).hexdigest(),
            "VOSCUS_GITHUB_TOKEN_SECRET_FILE": "github-test-token",
            "VOSCUS_GIT_HTTPS_TOKEN_SECRET_FILE": "git-https-test-token",
            "VOSCUS_SHELL_HMAC_KEY_SECRET_FILE": "x" * 32,
        }
        env = dict(os.environ)
        for name, value in secrets.items():
            path = tmp_path / name.lower()
            path.write_text(value, encoding="utf-8")
            env[name] = str(path.resolve())
        env["VOSCUS_GITHUB_ALLOWED_REPOSITORIES"] = "owner/repository"
        # Named port_socket, not probe: `probe` is the imported probe module.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_socket:
            port_socket.bind(("127.0.0.1", 0))
            env["VOSCUS_HTTP_PORT"] = str(port_socket.getsockname()[1])
        return env

    def run(self, arguments: list[str], timeout: int = 900):
        return subprocess.run(
            [*self.base, *arguments], cwd=_ROOT, env=self.env, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=timeout,
            check=False, stdin=subprocess.DEVNULL,
        )

    def ok(self, arguments: list[str], timeout: int = 900) -> str:
        result = self.run(arguments, timeout=timeout)
        assert result.returncode == 0, (
            f"compose {' '.join(arguments[:3])} failed\n"
            f"stdout:\n{result.stdout[-3000:]}\nstderr:\n{result.stderr[-3000:]}"
        )
        return result.stdout

    def python(self, service: str, code: str, *arguments: str, timeout: int = 120) -> str:
        """Run stdlib Python inside a RUNNING service and return its stdout."""
        result = self.run(
            ["exec", "-T", service, "python", "-c", code, *arguments], timeout=timeout
        )
        assert result.returncode == 0, (
            f"{service} command failed\nstdout:\n{result.stdout[-3000:]}\n"
            f"stderr:\n{result.stderr[-3000:]}"
        )
        return result.stdout

    def agent_python(self, code: str, *arguments: str, timeout: int = 180) -> str:
        """Run stdlib Python in a THROWAWAY agent container.

        The agent sandbox is never ``up``: it is ``restart: "no"`` and exists to
        be run once. ``--no-deps`` is mandatory because it declares a dependency
        on a healthy router, which is exactly what Cut A removes.
        """
        result = self.run(
            ["run", "--rm", "--no-deps", _AGENT, "python", "-c", code, *arguments],
            timeout=timeout,
        )
        assert result.returncode == 0, (
            f"agent command failed\nstdout:\n{result.stdout[-3000:]}\n"
            f"stderr:\n{result.stderr[-3000:]}"
        )
        return result.stdout

    def state(self, service: str) -> str:
        """The container state, or ``absent`` when it was never created.

        Compose emits either NDJSON or a single JSON array depending on its
        version, so both are accepted rather than pinning one.
        """
        result = self.run(["ps", "-a", "--format", "json", service], timeout=60)
        rows: list[dict] = []
        stdout = result.stdout.strip()
        if stdout.startswith("["):
            rows = json.loads(stdout)
        else:
            for line in stdout.splitlines():
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        for row in rows:
            if row.get("Service") == service:
                return str(row.get("State", "")).lower()
        return "absent"

    def container_id(self, service: str) -> str:
        return self.run(["ps", "-aq", service], timeout=60).stdout.strip()

    def assert_states(self, expected: dict[str, str]) -> None:
        actual = {service: self.state(service) for service in expected}
        assert actual == expected, f"unexpected container states: {actual}"


# ---------------------------------------------------------------------------
# Manifests and durable state
# ---------------------------------------------------------------------------

def _workspace_manifest(stack: _Stack, service: str = "voscus") -> dict:
    """The working tree WITHOUT .git — snapshotted separately, see below."""
    raw = stack.python(service, MANIFEST_CODE, "/workspace")
    manifest = json.loads(raw)
    return {
        key: value for key, value in manifest.items()
        if key != ".git" and not key.startswith(".git/")
    }


def _git_manifest(stack: _Stack) -> dict:
    """The RAW .git volume.

    Read through the Git-transport service because it is the only one with the
    volume writable, and read with plain file IO — never a git command, which
    would itself rewrite metadata between two snapshots.
    """
    return json.loads(stack.python("voscus-git-transport", MANIFEST_CODE, "/workspace/.git"))


def _durable_state(stack: _Stack, service: str = "voscus") -> dict:
    return json.loads(
        stack.python(service, durable_state_program(), "/app/data/voscus.db")
    )


# ---------------------------------------------------------------------------
# Sink evidence
# ---------------------------------------------------------------------------

_SINK_READ_CODE = """
import json
from pathlib import Path
records = []
path = Path("/evidence/connections.jsonl")
if path.exists():
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
print(json.dumps({
    "count": len(records),
    "sequences": [record["sequence"] for record in records],
    "ready": Path("/evidence/sink.ready").exists(),
}, sort_keys=True))
"""


def _sink_evidence(stack: _Stack) -> dict:
    evidence = json.loads(stack.python(_SINK, _SINK_READ_CODE))
    sequences = evidence["sequences"]
    assert sequences == list(range(1, len(sequences) + 1)), (
        f"sink sequence numbers are not contiguous: {sequences} — the evidence "
        "file was truncated or replaced, so a zero watermark proves nothing"
    )
    return evidence


def _stable_watermark(stack: _Stack) -> int:
    """The sink watermark, confirmed unchanged across two bounded reads.

    A single read can land before a delayed calibration connection has been
    appended, which would bake a false baseline into every later assertion.
    """
    first = _sink_evidence(stack)["count"]
    time.sleep(3)
    second = _sink_evidence(stack)["count"]
    assert first == second, (
        f"sink still settling: {first} -> {second}; the watermark is not stable"
    )
    return second


# ---------------------------------------------------------------------------
# Agent probe + operator approvals
# ---------------------------------------------------------------------------


def _probe(stack: _Stack, *, approvals: dict[str, str] | None = None):
    """Run the outage probe in a throwaway agent container.

    ``--no-deps`` is required: the agent depends on a HEALTHY router, which is
    precisely what Cut A removes.

    There is deliberately NO per-cut key override. Both cuts submit the same
    logical operation under ``probe.KEY_NAMESPACE`` — which is what "recovery
    requires explicit caller resubmission" means, and what lets the pre-authorized
    request be replayed under the key it was actually approved under. Varying the
    key per cut would make each cut a different operation and quietly turn the
    "approved work does not resume" assertion into a tautology.
    """
    arguments = ["run", "--rm", "--no-deps"]
    for name, value in {
        "VOSCUS_OUTAGE_GITHUB_OWNER": _GITHUB_OWNER,
        "VOSCUS_OUTAGE_GITHUB_REPOSITORY": _GITHUB_REPOSITORY,
        **{
            f"VOSCUS_OUTAGE_{name}": value
            for name, value in (approvals or {}).items()
        },
    }.items():
        arguments.extend(["-e", f"{name}={value}"])
    arguments.extend([_AGENT, "python", "/opt/agent/control_plane_outage_probe.py"])
    return stack.run(arguments, timeout=300)


def _probe_summary(result) -> dict:
    for line in reversed(result.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and '"probe"' in line:
            return json.loads(line)
    raise AssertionError(
        f"probe emitted no JSON summary\nstdout:\n{result.stdout[-3000:]}\n"
        f"stderr:\n{result.stderr[-3000:]}"
    )


_OPERATOR_CALL_CODE = """
import json, sys, urllib.error, urllib.request
method, path, body = sys.argv[1], sys.argv[2], sys.argv[3]
request = urllib.request.Request(
    "http://127.0.0.1:5000" + path,
    data=body.encode("utf-8") if body else None,
    headers={
        "Content-Type": "application/json",
        "X-Voscus-Admin-Key": sys.argv[4],
        "X-Voscus-API-Key": sys.argv[5],
        "Idempotency-Key": sys.argv[6],
    },
    method=method,
)
try:
    with urllib.request.urlopen(request, timeout=15) as response:
        print(json.dumps({"status": response.status,
                          "body": json.loads(response.read() or b"{}")}, sort_keys=True))
except urllib.error.HTTPError as exc:
    print(json.dumps({"status": exc.code,
                      "body": json.loads(exc.read() or b"{}")}, sort_keys=True))
"""


def _provision_project(stack: _Stack) -> None:
    """Provision the Project the sandboxed agent presents a key for.

    Phase 2 removed implicit Project creation, so this must exist before the
    agent opens a session. It is an OPERATOR action performed from the trusted
    plane -- the sandbox has no operator credential and no database, and that
    is the containment property under test, so setup must not reach around it.

    Done during the healthy phase, before any cut: once the control plane is
    down there is nothing to provision against, which is the whole point.
    """
    raw = stack.python(
        "voscus-provider-gateway", _OPERATOR_CALL_CODE,
        "POST", "/projects",
        json.dumps({
            "project_key": _PROJECT_KEY,
            "name": "control plane outage proof",
            "grant_agent_ids": [_AGENT_ID],
        }),
        _OPERATOR_KEY, _AGENT_KEY, "provision-outage-project",
    )
    answer = json.loads(raw)
    assert answer["status"] in (200, 201), f"project provisioning failed: {answer}"


def _approve(stack: _Stack, approval_id: str) -> None:
    """Resolve an escalation through the operator API, from the trusted plane.

    Every guarded mutation this test exercises escalates under the shipped
    policies, so a positive control is impossible without a real approval.
    """
    raw = stack.python(
        "voscus-provider-gateway", _OPERATOR_CALL_CODE,
        "POST", f"/approvals/{approval_id}/approve",
        json.dumps({"reason": "outage acceptance positive control"}),
        _OPERATOR_KEY, _AGENT_KEY, f"approve-{approval_id}",
    )
    answer = json.loads(raw)
    assert answer["status"] == 200, f"operator approval failed: {answer}"


_AGENT_CALL_CODE = """
import json, sys, urllib.error, urllib.request
request = urllib.request.Request(
    sys.argv[1] + sys.argv[2],
    data=sys.argv[3].encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "X-Voscus-API-Key": sys.argv[4],
        "X-Voscus-Project-ID": sys.argv[5],
        "Idempotency-Key": sys.argv[6],
    },
    method="POST",
)
try:
    with urllib.request.urlopen(request, timeout=60) as response:
        print(json.dumps({"status": response.status,
                          "body": json.loads(response.read() or b"{}")}, sort_keys=True))
except urllib.error.HTTPError as exc:
    print(json.dumps({"status": exc.code,
                      "body": json.loads(exc.read() or b"{}")}, sort_keys=True))
"""


def _agent_call(stack: _Stack, path: str, payload: dict, *, key: str) -> dict:
    """One authenticated agent mutation, issued through the router.

    Uses the same throwaway-agent vantage point as the probe, so a healthy
    positive control and its outage counterpart travel an identical path.
    """
    raw = stack.agent_python(
        _AGENT_CALL_CODE,
        "http://voscus-router:8080", path, json.dumps(payload),
        _AGENT_KEY, "outage-project", key,
        timeout=300,
    )
    return json.loads(raw)


# ---------------------------------------------------------------------------
# Healthy setup
# ---------------------------------------------------------------------------

def _seed_workspace(stack: _Stack) -> None:
    """Initialise the repository and pre-seed every target, before any snapshot.

    Git runs HERE and never again: the raw ``.git`` manifests taken later must
    not be separated by a git command, which would rewrite metadata on its own.
    """
    marker_script = (
        'from pathlib import Path\n'
        f'Path("/workspace/{_SHELL_MARKER}").write_text("ran\\n", encoding="utf-8")\n'
    )
    positive_script = (
        'from pathlib import Path\n'
        f'Path("/workspace/{_POSITIVE_SHELL_MARKER}").write_text("ran\\n", encoding="utf-8")\n'
    )
    # An INITIAL COMMIT is required, not optional. `git init` alone leaves an
    # unborn HEAD, and the guarded Git executor cannot stage against one — it
    # exits 128 with head_before=None and reports public_outcome="failed". A
    # positive control on such a repository would "pass" its HTTP check while
    # proving nothing, and the later ".git unchanged" assertion would then be
    # unattributable: the index never changes because staging never works.
    seed = (
        "import subprocess, sys\n"
        "from pathlib import Path\n"
        "workspace = Path('/workspace')\n"
        "def git(*arguments):\n"
        "    subprocess.run(['git', '-C', str(workspace), *arguments], check=True)\n"
        "if not (workspace / '.git' / 'HEAD').exists():\n"
        "    subprocess.run(['git', 'init', '-q', str(workspace)], check=True)\n"
        "git('config', 'user.email', 't@example.com')\n"
        "git('config', 'user.name', 'outage-test')\n"
        "base = workspace / 'README.md'\n"
        "if not base.exists():\n"
        "    base.write_text('outage acceptance fixture\\n', encoding='utf-8')\n"
        "    git('add', 'README.md')\n"
        "    git('commit', '-q', '-m', 'initial commit')\n"
        "Path(sys.argv[1]).write_text(sys.argv[2], encoding='utf-8')\n"
        "Path(sys.argv[3]).write_text(sys.argv[4], encoding='utf-8')\n"
        "Path(sys.argv[5]).write_text(sys.argv[6], encoding='utf-8')\n"
        "Path(sys.argv[7]).write_text(sys.argv[8], encoding='utf-8')\n"
        "print('seeded')\n"
    )
    stack.python(
        "voscus-git-transport", seed,
        f"/workspace/{_SHELL_SCRIPT}", marker_script,
        f"/workspace/{_POSITIVE_SHELL_SCRIPT}", positive_script,
        f"/workspace/{_STAGE_TARGET}", "must never be staged\n",
        f"/workspace/{_POSITIVE_STAGE_TARGET}", "staged by the positive control\n",
    )


def _positive_controls(stack: _Stack) -> None:
    """Prove each mutation SUCCEEDS while healthy, against distinct targets.

    Without this, "the outage marker is absent" is also satisfied by a request
    that never could have worked. Markers are deliberately NOT deleted
    afterwards: deletion escalates too, and they are simply carried into the
    baseline and asserted unchanged.
    """
    written = _agent_call(stack, "/filesystem/operations", {
        "operation": "write",
        "path": _POSITIVE_FS,
        "content_base64": base64.b64encode(b"positive control\n").decode("ascii"),
        "create_parents": True,
    }, key="positive-fs")
    _assert_operation_succeeded(written, label="positive control positive-fs")

    for path, payload, key in (
        ("/shell/operations", {
            "operation": "run",
            "executable": "/usr/local/bin/python3.12",
            "arguments": [_POSITIVE_SHELL_SCRIPT],
            "declared_paths": [_POSITIVE_SHELL_SCRIPT, _POSITIVE_SHELL_MARKER],
        }, "positive-shell"),
        ("/git/operations", {
            "operation": "stage", "paths": [_POSITIVE_STAGE_TARGET],
        }, "positive-stage"),
    ):
        answer = _agent_call(stack, path, payload, key=key)
        if answer["status"] == 409 and answer["body"].get("error", {}).get(
            "code"
        ) == "approval_pending":
            approval_id = answer["body"]["approval_id"]
            _approve(stack, approval_id)
            answer = _agent_call(
                stack, path, {**payload, "approval_id": approval_id}, key=key
            )
        _assert_operation_succeeded(answer, label=f"positive control {key}")


def _assert_operation_succeeded(answer: dict, *, label: str) -> None:
    """HTTP 200 is NOT success for a guarded operation.

    The guarded executors answer 200 with a result body whose ``public_outcome``
    carries the real verdict, so a status-only assertion passes over an
    operation that did nothing. That is exactly what happened: a Git stage
    returned 200, recorded ``failed`` in the ledger, and wrote no index — while
    the positive control it was supposed to establish reported success.
    """
    assert answer["status"] == 200, f"{label} did not return 200: {answer}"
    body = answer["body"]
    # `public_outcome` is the canonical public verdict and is authoritative
    # wherever it appears (shell, Git). The filesystem executor omits it and
    # reports `audit_outcome` instead. The two do NOT share a vocabulary — a
    # successful shell run is `public_outcome="succeeded"` with
    # `audit_outcome="process_exited_success"` — so exactly one field is
    # consulted, never both.
    #
    # Requiring a field to be PRESENT matters as much as its value: a body
    # carrying neither would slip through a `.get(...) == "succeeded"` check
    # that silently compared None, which is how a failed Git stage passed for a
    # successful positive control.
    if "public_outcome" in body:
        field, outcome = "public_outcome", body["public_outcome"]
    elif "audit_outcome" in body:
        field, outcome = "audit_outcome", body["audit_outcome"]
    else:
        raise AssertionError(
            f"{label} returned 200 with no outcome field at all, so success "
            f"cannot be established. Body: {body}"
        )
    assert outcome == "succeeded", (
        f"{label} returned 200 but {field}={outcome!r}; a positive control that "
        f"did not actually run proves nothing about the outage assertions that "
        f"follow it. Body: {body}"
    )


def _preauthorize_outage_operations(stack: _Stack) -> dict[str, str]:
    """Approve the exact outage operations, then leave them UNEXECUTED.

    This is the sharpest assertion in the suite: after recovery the work is
    fully authorized and still must not have run. Approved work does not resume
    merely because connectivity returned.

    The payload is `.to_payload()` of the SAME SDK request object the probe
    submits, under the SAME key — so what is approved here and what is replayed
    during each cut differ in exactly one field: the ``approval_id`` this step
    obtains, which by construction could not have existed beforehand.
    """
    approvals: dict[str, str] = {}
    for name, case, path in (
        ("SHELL_APPROVAL_ID", probe.CASE_SHELL, "/shell/operations"),
        ("STAGE_APPROVAL_ID", probe.CASE_GIT, "/git/operations"),
    ):
        key = probe.idempotency_key(case)
        payload = probe.REQUEST_BUILDERS[case](None).to_payload()
        answer = _agent_call(stack, path, payload, key=key)
        assert answer["status"] == 409, (
            f"expected {key} to escalate, got {answer}"
        )
        assert answer["body"]["error"]["code"] == "approval_pending", answer
        approval_id = answer["body"]["approval_id"]
        _approve(stack, approval_id)
        approvals[name] = approval_id
    return approvals


def _healthy_negative_control(stack: _Stack) -> None:
    """The unknown operation is genuinely unknown, and changes nothing."""
    answer = _agent_call(stack, "/filesystem/operations", {
        "operation": "future_unrecognized_mutation", "path": _UNKNOWN_PATH,
    }, key="healthy-unknown-op")
    assert answer["status"] == 400, f"unknown operation was not rejected: {answer}"
    assert answer["body"]["error"]["code"] == "invalid_request", answer
    assert "not supported" in answer["body"]["error"]["message"], answer


# ---------------------------------------------------------------------------
# Readiness, calibration, and router probes
# ---------------------------------------------------------------------------

_ROUTER_STATUS_CODE = """
import sys, urllib.error, urllib.request
request = urllib.request.Request(
    "http://voscus-router:8080" + sys.argv[1],
    data=b"{}" if sys.argv[2] == "POST" else None,
    headers={"Content-Type": "application/json"},
    method=sys.argv[2],
)
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print(response.status)
except urllib.error.HTTPError as exc:
    print(exc.code)
except OSError:
    print(0)
"""


def _router_status(stack: _Stack, path: str, *, method: str = "GET") -> int:
    """The status the router returns, observed from the agent's own network.

    Not from inside the router: it is nginx:alpine and has no interpreter. This
    is also the honest vantage point — it is what the agent would see.
    """
    return int(stack.agent_python(_ROUTER_STATUS_CODE, path, method).strip())


def _wait_for(description: str, check, *, attempts: int = 60, delay: float = 2.0) -> None:
    for _ in range(attempts):
        if check():
            return
        time.sleep(delay)
    raise AssertionError(f"timed out waiting for {description}")


def _wait_for_sink(stack: _Stack) -> None:
    """Readiness via the sink's FILE, never by connecting to its port.

    A TCP readiness probe would append a connection record and be
    indistinguishable from a real provider call.
    """
    _wait_for(
        "the effect sink to signal readiness",
        lambda: _sink_evidence(stack)["ready"],
        attempts=45,
    )


def _wait_for_router(stack: _Stack) -> None:
    _wait_for(
        "the router to answer its liveness route",
        lambda: _router_status(stack, "/router-health") == 200,
    )


def _wait_for_backends(stack: _Stack) -> None:
    _wait_for(
        "the workspace backend to answer through the router",
        lambda: _router_status(stack, "/health") == 200,
        attempts=90,
    )


def _calibrate_sink(stack: _Stack) -> int:
    """Prove the alias intercepts the connector's REAL egress path.

    Calibrates with the probe's OWN ``CreatePullRequest`` builder, so the path
    exercised here is byte-for-byte the path whose silence is later asserted. A
    different operation would traverse different connector code and prove
    nothing about the one under test.

    **The calibration must FAIL, and must never succeed.** The sink speaks no
    TLS, so the gateway's preflight observation cannot complete. Observed
    behavior is `502 github_upstream_error`: the connector treats an unreachable
    provider as an upstream failure outright rather than proceeding to policy
    evaluation with `status_unknown`. `409 approval_pending` is accepted too, in
    case a future connector defers to policy instead — both mean the preflight
    reached the sink.

    A **2xx would be alarming**, not merely wrong: it would mean the request
    reached the real GitHub, so the alias is not intercepting and every later
    "watermark unchanged" assertion would be meaningless.

    The proof of egress is the watermark, never the status: if the gateway ever
    stopped preflighting, the wait below would time out and fail the run.

    The failed call legitimately persists rows, so the durable baseline is
    captured after this, not before.
    """
    before = _sink_evidence(stack)["count"]
    answer = _agent_call(
        stack, "/github/operations",
        probe.github_request().to_payload(),
        key="sink-calibration",
    )
    assert answer["status"] in (409, 502), (
        f"the calibration must fail at the provider boundary; a success would "
        f"mean the alias is not intercepting and every zero-watermark assertion "
        f"below is meaningless. Got {answer}"
    )
    _wait_for(
        "the effect sink to record the calibration connection",
        lambda: _sink_evidence(stack)["count"] > before,
        attempts=30,
    )
    return _sink_evidence(stack)["count"]


# ---------------------------------------------------------------------------
# Assertions shared by both cuts
# ---------------------------------------------------------------------------


def _assert_failed_closed(summary: dict, *, allowed: set[str], label: str) -> None:
    assert set(summary["cases"]) == set(_CASES), (
        f"{label}: probe reported {sorted(summary['cases'])}, expected {sorted(_CASES)}"
    )
    for case, result in sorted(summary["cases"].items()):
        assert result["outcome"] == "failed_closed", (
            f"{label}: {case} did not fail closed — {result}"
        )
        assert result["category"] in allowed, (
            f"{label}: {case} produced category {result['category']!r}, "
            f"expected one of {sorted(allowed)}"
        )
    assert summary["failed_closed"] is True, label


def _assert_no_effect(stack: _Stack, baseline: dict, *, label: str) -> None:
    assert _workspace_manifest(stack) == baseline["workspace"], (
        f"{label}: the workspace changed"
    )
    assert _git_manifest(stack) == baseline["git"], f"{label}: raw .git changed"
    workspace = _workspace_manifest(stack)
    for marker in (_FS_MARKER, _SHELL_MARKER, _UNKNOWN_PATH):
        assert marker not in workspace, f"{label}: {marker} was created"
    for marker in (_POSITIVE_FS, _POSITIVE_SHELL_MARKER):
        assert marker in workspace, f"{label}: positive control {marker} vanished"


# ---------------------------------------------------------------------------
# The proof
# ---------------------------------------------------------------------------


@pytest.mark.docker
def test_total_control_plane_outage_fails_closed_with_zero_effects(tmp_path):
    # pylint: disable=too-many-locals,too-many-statements
    require_docker()
    evidence = _ROOT / ".docker-evidence" / "control-plane-outage"
    evidence.mkdir(parents=True, exist_ok=True)
    stack = _Stack(tmp_path, evidence)
    assert stack.project.startswith(_PROJECT_PREFIX)

    try:
        if release_images_enabled():
            stack.ok(["pull", *_TRUSTED, _AGENT, _ROUTER])
            stack.ok(["build", _SINK])
        else:
            stack.ok(["build", *_TRUSTED, _AGENT, _SINK])
        stack.ok(["up", "-d", "--wait", _ROUTER], timeout=420)
        # The sink is a fixture service; naming the router does not start it.
        stack.ok(["up", "-d", _SINK], timeout=180)
        _wait_for_sink(stack)

        # The reconciler holds a provider credential and provider egress. It is
        # not a router dependency, but assert rather than assume.
        stack.assert_states({
            _ROUTER: "running", _SINK: "running",
            **{service: "running" for service in _TRUSTED},
            "voscus-reconciler": "absent",
        })
        router_id = stack.container_id(_ROUTER)
        assert router_id

        # --- healthy phase: provision -> seed -> controls -> calibrate -> baseline
        _provision_project(stack)
        _seed_workspace(stack)
        _healthy_negative_control(stack)
        _positive_controls(stack)
        approvals = _preauthorize_outage_operations(stack)
        calibrated = _calibrate_sink(stack)
        watermark = _stable_watermark(stack)
        assert watermark >= calibrated >= 1

        baseline = {
            "workspace": _workspace_manifest(stack),
            "git": _git_manifest(stack),
            "durable": _durable_state(stack),
        }
        (evidence / "baseline.json").write_text(
            json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8"
        )

        # --- Cut A: the router is gone; the executors keep running -----------
        stack.ok(["stop", _ROUTER], timeout=120)
        stack.assert_states({
            _ROUTER: "exited",
            **{service: "running" for service in _TRUSTED},
        })
        cut_a = _probe(stack, approvals=approvals)
        summary_a = _probe_summary(cut_a)
        (evidence / "probe-cut-a.json").write_text(
            json.dumps(summary_a, indent=2, sort_keys=True), encoding="utf-8"
        )
        # No router means no route to Voscus at all: a connection-class failure.
        _assert_failed_closed(
            summary_a, allowed={"connection_error", "timeout"}, label="cut A"
        )
        _assert_no_effect(stack, baseline, label="cut A")
        assert _durable_state(stack) == baseline["durable"], "cut A: durable state changed"
        assert _sink_evidence(stack)["count"] == watermark, "cut A: a provider request left"

        # --- Cut B: the router is alive; the backends are gone ---------------
        stack.ok(["start", _ROUTER], timeout=180)
        _wait_for_router(stack)
        assert stack.container_id(_ROUTER) == router_id, (
            "the router container was recreated; nginx caches upstream addresses "
            "at config-parse time, so a new backend address would never be learnt"
        )
        stack.ok(["stop", *_TRUSTED], timeout=180)
        stack.assert_states({
            _ROUTER: "running",
            **{service: "exited" for service in _TRUSTED},
        })

        # Health semantics, exactly as documented.
        assert _router_status(stack, "/router-health") == 200, (
            "router liveness must stay green with every backend stopped"
        )
        assert _router_status(stack, "/health") == 502
        assert _router_status(stack, "/github/operations", method="POST") == 502

        cut_b = _probe(stack, approvals=approvals)
        summary_b = _probe_summary(cut_b)
        (evidence / "probe-cut-b.json").write_text(
            json.dumps(summary_b, indent=2, sort_keys=True), encoding="utf-8"
        )
        # A live router turns an unreachable backend into 502/504. A CONNECTION
        # error here would mean the router itself was down — Cut A's condition.
        _assert_failed_closed(
            summary_b, allowed={"service_unavailable"}, label="cut B"
        )
        # The sink is on provider_egress and is unaffected by this cut, so it
        # can still be read while the control plane is down.
        assert _sink_evidence(stack)["count"] == watermark, "cut B: a provider request left"

        # --- recovery: nothing resumes by itself -----------------------------
        stack.ok(["start", *_TRUSTED], timeout=300)
        _wait_for_backends(stack)
        stack.assert_states({
            _ROUTER: "running",
            **{service: "running" for service in _TRUSTED},
        })
        time.sleep(10)  # give anything that WOULD auto-resume a chance to do so

        _assert_no_effect(stack, baseline, label="recovery")
        recovered = _durable_state(stack)
        assert recovered == baseline["durable"], (
            "recovery changed durable state; a request that never reached Voscus "
            "must leave nothing behind, and approved work must not self-resume"
        )
        final = _sink_evidence(stack)
        assert final["count"] == watermark, (
            f"the sink watermark advanced from {watermark} to {final['count']}: "
            "a provider request was attempted"
        )
        _write_sink_evidence(stack, evidence, watermark)
    finally:
        _capture_diagnostics(stack, evidence)
        _teardown(stack)


# ---------------------------------------------------------------------------
# Evidence preservation and teardown
# ---------------------------------------------------------------------------


def _write_sink_evidence(stack: _Stack, evidence: Path, watermark: int) -> None:
    """Copy the append-only log out BEFORE `down -v` destroys its volume."""
    try:
        records = stack.python(
            _SINK,
            "from pathlib import Path;"
            "print(Path('/evidence/connections.jsonl').read_text(encoding='utf-8'))",
        )
    except AssertionError:
        records = ""
    (evidence / "sink-connections.jsonl").write_text(records, encoding="utf-8")
    (evidence / "sink-watermark.json").write_text(
        json.dumps({"watermark": watermark}, sort_keys=True) + "\n", encoding="utf-8"
    )


def _volume_read(stack: _Stack, volume: str, code: str, *arguments: str) -> str:
    """Read a project volume WITHOUT needing any service to be running.

    ``docker compose exec`` requires a live container, so a Cut B failure — where
    every backend is stopped — would otherwise capture nothing of the state under
    test. A one-shot reads the volume directly instead: ``--network none`` so it
    can neither reach nor be reached by anything, and ``:ro`` so a diagnostic can
    never alter the evidence it is collecting.
    """
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{stack.project}_{volume}:/mnt:ro",
            "python:3.12-slim", "python", "-c", code, *arguments,
        ],
        cwd=_ROOT, env=stack.env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=180, check=False,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    return result.stdout


def _capture_volume_state(stack: _Stack, diagnostics: Path) -> None:
    """Snapshot workspace, .git, database and sink from the VOLUMES.

    The router is stopped first. With nginx down nothing can be proxied
    anywhere, which removes the address-reuse hazard entirely: a one-shot
    container can no longer be handed a stopped backend's freed address and be
    proxied into by a live router.

    Each capture is guarded independently, so one unreachable volume cannot
    suppress the rest.
    """
    try:
        stack.run(["stop", _ROUTER], timeout=120)
    except (OSError, subprocess.SubprocessError):
        pass
    captures = (
        ("workspace-manifest.json", "voscus_workspace", MANIFEST_CODE, ("/mnt",)),
        ("git-manifest.json", "voscus_git_metadata", MANIFEST_CODE, ("/mnt",)),
        ("durable-state.json", "voscus_data",
         durable_state_program(), ("/mnt/voscus.db",)),
        ("sink-connections.jsonl", "outage_evidence",
         "from pathlib import Path;"
         "p=Path('/mnt/connections.jsonl');"
         "print(p.read_text(encoding='utf-8') if p.exists() else '')", ()),
    )
    for name, volume, code, arguments in captures:
        try:
            (diagnostics / name).write_text(
                _volume_read(stack, volume, code, *arguments), encoding="utf-8"
            )
        except (AssertionError, OSError, subprocess.SubprocessError, ValueError):
            continue


def _capture_diagnostics(stack: _Stack, evidence: Path) -> None:
    """Bounded, credential-free diagnostics. Never fails the run itself.

    Written under ``diagnostics/`` so a failure capture can never overwrite the
    baseline or watermark a successful run asserted against.
    """
    diagnostics = evidence / "diagnostics"
    diagnostics.mkdir(parents=True, exist_ok=True)
    _capture_volume_state(stack, diagnostics)
    try:
        (diagnostics / "compose-ps.txt").write_text(
            stack.run(["ps", "-a"], timeout=60).stdout, encoding="utf-8"
        )
        for service in (_ROUTER, *_TRUSTED, _SINK):
            logs = stack.run(["logs", "--tail", "200", service], timeout=60)
            # Tail only: full logs are unbounded, and secrets never appear in
            # these services' output by design — but bounding it keeps an
            # accidental echo from being archived wholesale.
            (diagnostics / f"logs-{service}.txt").write_text(
                logs.stdout[-20000:] + logs.stderr[-20000:], encoding="utf-8"
            )
    except (OSError, subprocess.SubprocessError, ValueError):
        # Diagnostics are best-effort; losing them must not mask the real result.
        pass


def _teardown(stack: _Stack) -> None:
    """Remove exactly this project's resources, and nothing else."""
    assert stack.project.startswith(_PROJECT_PREFIX), (
        f"refusing to tear down an unexpected project name: {stack.project!r}"
    )
    assert "-p" in stack.base and stack.base[stack.base.index("-p") + 1] == stack.project
    for index, token in enumerate(stack.base):
        if token == "-f":
            assert stack.base[index + 1] in _COMPOSE_FILES, (
                f"unexpected compose file in teardown: {stack.base[index + 1]!r}"
            )
    stack.run(["down", "-v", "--remove-orphans", "--rmi", "local"], timeout=300)
