"""Harness for the GitHub crash-window matrix (audit Gate 3, checklist item 3.5).

Production-shaped means what it already means in this repository: the real Flask
application served by ``werkzeug.serving.make_server`` on a loopback port, driven
by the real ``voscus_sdk`` clients over real sockets.  Two things are new here.

**The provider stand-in is file backed.**  ``FileBackedGitHubProvider`` keeps its
canonical GitHub state in a JSON file and appends every call to a JSONL log, so
both survive a process death.  A stand-in that lived only in memory could not
prove anything about a crash, because the evidence would die with the process.

**One window needs a real process.**  Raising in-process proves nothing: every
exception that escapes ``GitHubGateway.execute`` is caught by the outer
``except BaseException`` in ``github_gateway/service.py`` which calls
``idempotency.release(...)``, so ownership is handed back tidily and no lease is
ever stranded.  ``ApprovalPendingError`` takes that same path, which is why the
approval-pending 409 also arrives with the lease already released.  The only
honest pre-dispatch crash is therefore a real process death, and it is induced by
``os._exit(137)`` from inside a preflight GET of the *owning* request — no
``except``, no ``finally``, no ``atexit``, and no production code patched.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlparse

from werkzeug.serving import make_server

from scripts.release_evidence_manifest import (
    GITHUB_CRASH_OPERATIONS,
    GITHUB_CRASH_WINDOWS,
)
from tests.project_provisioning import provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.github_gateway import GitHubCredential, GitHubGateway, GitHubGatewayConfig
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.models import GitHubOperation
from voscus.github_gateway.recovery import GitHubEvidenceVerifier
from voscus.transport.errors import TransportTimeoutError
from voscus.transport.models import HttpRequest, HttpResponse
from voscus_sdk import VoscusClient, VoscusOperatorClient
from voscus_sdk.models.github import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)

ROOT = Path(__file__).resolve().parents[1]

AGENT_KEY = "crash-matrix-agent-key"
OPERATOR_KEY = "crash-matrix-operator-key"
AGENT_NAME = "crash-matrix-agent"
OWNER = "octocat"
REPOSITORY = "hello-world"
REPOSITORY_FULL = f"{OWNER}/{REPOSITORY}"
API_BASE = "https://api.github.com"
PROTECTED_BRANCH = "main"
WORKING_BRANCH = "dev"
FEATURE_BRANCH = "feature"
WORKFLOW_ID = "ci.yml"

FEATURE_SHA = "f" * 40
MAIN_SHA = "a" * 40
WORKING_SHA = "d" * 40
STALE_SHA = "5" * 40

# The content cell overwrites a seeded file rather than creating one, so the
# expected-blob precondition is a real check with something to check against.
SEED_CONTENT = b"seed notes for the crash matrix\n"

# The one credential-shaped literal the containment sweep hunts for. It matches
# GitHubCredential.for_test so the sweep is checking the token the gateway
# actually holds, not a decorative constant.
PROVIDER_TOKEN = "ghp_test_token_not_a_real_credential"  # nosec B105

# Injected into every provider JSON body. It is not on any normalizer's
# allowlist, so its presence anywhere in persisted state would mean a raw
# provider response had been stored rather than a typed safe result.
PROVIDER_RAW_MARKER = "raw-provider-body-must-not-persist"

# How long a freshly spawned server child may take to import the application,
# migrate, and bind a port. See ChildServer.start for why this is deliberately
# generous rather than tight.
STARTUP_TIMEOUT_SECONDS = 300


# ---------------------------------------------------------------------------
# Drift protection
# ---------------------------------------------------------------------------
#
# Import-time, exactly like the guarded-mutation matrix: adding an eighth
# GitHubOperation member fails COLLECTION until the matrix has a row for it,
# rather than silently shipping an operation with no crash evidence.

_EXPECTED_OPERATIONS = {f"github.{operation.value}" for operation in GitHubOperation}
if set(GITHUB_CRASH_OPERATIONS) != _EXPECTED_OPERATIONS:
    raise AssertionError(
        "the GitHub crash-window matrix must enumerate every gateway mutation "
        f"(missing={sorted(_EXPECTED_OPERATIONS - set(GITHUB_CRASH_OPERATIONS))}, "
        f"unexpected={sorted(set(GITHUB_CRASH_OPERATIONS) - _EXPECTED_OPERATIONS)})"
    )


def operation_enum(operation: str) -> GitHubOperation:
    """Map a matrix operation identifier back to its enum member."""
    return GitHubOperation(operation.removeprefix("github."))


# ---------------------------------------------------------------------------
# Durable provider state
# ---------------------------------------------------------------------------


CORRELATED_WORKFLOW = (
    'name: Correlated CI\n'
    'run-name: "voscus:${{ inputs.voscus_correlation_id }}"\n'
    'on:\n'
    '  workflow_dispatch:\n'
    '    inputs:\n'
    '      voscus_correlation_id:\n'
    '        required: true\n'
    '        type: string\n'
    'jobs:\n'
    '  proof:\n'
    '    runs-on: ubuntu-latest\n'
    '    steps:\n'
    '      - run: echo ok\n'
).encode("utf-8")


def _blob(content: bytes) -> dict[str, Any]:
    return {
        "encoding": "base64",
        "content": base64.b64encode(content).decode("ascii"),
        "sha": hashlib.sha1(content).hexdigest(),  # nosec B324 - blob id, not security
    }


SEED_CONTENT_SHA = _blob(SEED_CONTENT)["sha"]


# ---------------------------------------------------------------------------
# Commits
# ---------------------------------------------------------------------------
#
# The provider models real commits because attribution needs them. A content
# update is only attributable to this operation if recovery can find the exact
# commit it produced, read that commit's message trailer, and check the state
# its parent was in. A provider that stored blobs in a flat ref::path map and
# discarded the commit SHA it invented could not express any of that, so a
# verifier tested against it would be tested against nothing.
#
# Shape follows the GitHub API: a commit carries `commit.message`, `parents`
# and `files`. The path->blob snapshot each commit produced is kept in a
# separate `trees` map rather than inside the commit object, so nothing that is
# not part of GitHub's response shape is ever returned to the client.


def _commit_sha(parent: str | None, path: str, message: str, content: bytes) -> str:
    """A deterministic 40-hex commit id, so tests can predict nothing by luck."""
    material = f"{parent or ''}|{path}|{message}|{hashlib.sha256(content).hexdigest()}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:40]


def _commit_json(
    sha: str, *, message: str, parents: list[str], files: list[str],
) -> dict[str, Any]:
    """The DETAIL shape, as ``GET /commits/{sha}`` returns it."""
    return {
        "sha": sha,
        "commit": {"message": message},
        "parents": [{"sha": parent} for parent in parents],
        "files": [{"filename": name} for name in files],
        "url": f"{API_BASE}/repos/{REPOSITORY_FULL}/commits/{sha}",
        "html_url": f"https://github.test/{REPOSITORY_FULL}/commit/{sha}",
    }


def _abbreviated_commit(commit: dict[str, Any]) -> dict[str, Any]:
    """The LIST shape, as ``GET /commits`` returns it — deliberately poorer.

    GitHub's list-commits response carries the sha, the commit metadata, the
    parents and some URLs. It does **not** carry ``files``; only the per-commit
    detail endpoint does. Serving the detail object from the list endpoint would
    let a verifier read changed-file evidence that production would never
    receive, turning a real defect into a green test — which is exactly what
    happened before this projection existed.
    """
    return {
        key: value for key, value in commit.items() if key != "files"
    }


def _resolve_ref(ref: str, state: dict[str, Any]) -> str | None:
    """A ref is a branch name or a commit SHA; both resolve to a commit."""
    tip = state["branches"].get(ref)
    if tip is not None:
        return tip
    return ref if ref in state["commits"] else None


class ProviderStore:
    """File-backed provider state and call log, durable across process death."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.state_path = root / "provider-state.json"
        self.calls_path = root / "provider-calls.jsonl"

    # -- state ------------------------------------------------------------
    def seed(self, state: Mapping[str, Any]) -> None:
        self.save(dict(state))
        self.calls_path.write_text("", encoding="utf-8")

    def load(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def save(self, state: Mapping[str, Any]) -> None:
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(state, sort_keys=True), encoding="utf-8",
        )
        temporary.replace(self.state_path)

    def update(self, **fields: Any) -> None:
        state = self.load()
        state.update(fields)
        self.save(state)

    # -- call log ---------------------------------------------------------
    def record(self, method: str, url: str) -> None:
        with self.calls_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"method": method, "url": url}) + "\n")

    def calls(self) -> list[tuple[str, str]]:
        if not self.calls_path.exists():
            return []
        return [
            (item["method"], item["url"])
            for item in (
                json.loads(line)
                for line in self.calls_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
        ]

    def mutations(self) -> list[tuple[str, str]]:
        return [call for call in self.calls() if call[0] != "GET"]


def seed_state(operation: str) -> dict[str, Any]:
    """Return the provider pre-state for one operation's cell.

    Each operation gets its own repository picture so a fixture for one cell can
    never satisfy another's evidence query — the create-pull-request listing in
    particular must be provably empty before dispatch.
    """
    working_tree = {
        f".github/workflows/{WORKFLOW_ID}": _blob(CORRELATED_WORKFLOW),
        CONTENT_PATH: _blob(SEED_CONTENT),
    }
    state: dict[str, Any] = {
        "default_branch": PROTECTED_BRANCH,
        "branches": {PROTECTED_BRANCH: MAIN_SHA, FEATURE_BRANCH: FEATURE_SHA,
                     WORKING_BRANCH: WORKING_SHA},
        "pulls": {},
        "next_pull": 101,
        # Every branch tip is a real commit, so a ref can be resolved uniformly
        # whether it names a branch or a commit.
        "commits": {
            sha: _commit_json(
                sha, message="seed", parents=[], files=sorted(tree),
            )
            for sha, tree in (
                (MAIN_SHA, {}), (FEATURE_SHA, {}), (WORKING_SHA, working_tree),
            )
        },
        "trees": {MAIN_SHA: {}, FEATURE_SHA: {}, WORKING_SHA: working_tree},
        "releases": {},
        "next_release": 9001,
        "workflow_runs": [],
        "next_run": 5001,
        "crash_armed": False,
        "crash_consumed": False,
        "lose_response": False,
        "apply_before_losing": True,
        "malformed_listing": False,
    }
    enum = operation_enum(operation)
    if enum is GitHubOperation.UPDATE_PULL_REQUEST:
        state["pulls"]["101"] = _pull_json(
            101, title="seed title", body="seed body",
            head_ref=FEATURE_BRANCH, head_sha=FEATURE_SHA, base=WORKING_BRANCH,
        )
    elif enum is GitHubOperation.MERGE_PULL_REQUEST:
        state["pulls"]["102"] = _pull_json(
            102, title="merge me", body="merge body",
            head_ref=FEATURE_BRANCH, head_sha=FEATURE_SHA, base=WORKING_BRANCH,
        )
    elif enum is GitHubOperation.DELETE_BRANCH:
        state["branches"]["stale"] = STALE_SHA
    return state


def _pull_json(
    number: int, *, title: str, body: str | None, head_ref: str, head_sha: str,
    base: str, draft: bool = False, merged: bool = False, state: str = "open",
) -> dict[str, Any]:
    return {
        "number": number, "state": state, "draft": draft, "mergeable": True,
        "merged": merged, "title": title, "body": body,
        "html_url": f"https://github.test/{REPOSITORY_FULL}/pull/{number}",
        "head": {"ref": head_ref, "sha": head_sha,
                 "label": f"{OWNER}:{head_ref}",
                 "repo": {"full_name": REPOSITORY_FULL}},
        "base": {"ref": base},
    }


# ---------------------------------------------------------------------------
# The provider stand-in
# ---------------------------------------------------------------------------


class FileBackedGitHubProvider:
    """A stateful GitHub stand-in whose state and call log outlive the process."""

    def __init__(self, store: ProviderStore) -> None:
        self._store = store
        self._lock = threading.Lock()

    # -- transport interface ----------------------------------------------
    def send(self, request: HttpRequest) -> HttpResponse:
        with self._lock:
            self._store.record(request.method, request.url)
            state = self._store.load()
            path, query = _split(request.url)
            if request.method == "GET":
                self._maybe_crash(state)
                return _json_response(*self._get(path, query, state))
            if state.get("lose_response") and not state.get("apply_before_losing", True):
                # The call was made and is recorded, but the provider never
                # applied it. The caller cannot tell this apart from the applied
                # case, which is precisely why the outcome must stay UNKNOWN
                # rather than being guessed either way.
                raise TransportTimeoutError()
            status, body = self._mutate(request.method, path, request, state)
            self._store.save(state)
            if state.get("lose_response") and status < 300:
                # The mutation is durable on the provider side; only the
                # response is lost. This is what makes the outcome genuinely
                # ambiguous rather than merely failed.
                raise TransportTimeoutError()
            return _json_response(status, body)

    # -- crash seam --------------------------------------------------------
    def _maybe_crash(self, state: dict[str, Any]) -> None:
        """Die on the first GET after arming, exactly once, with no cleanup."""
        if not state.get("crash_armed") or state.get("crash_consumed"):
            return
        state["crash_consumed"] = True
        self._store.save(state)
        # os._exit runs no except/finally/atexit handler, so the gateway's
        # outer BaseException handler never releases the ledger lease. That
        # stranded lease is the whole point of this window.
        os._exit(137)  # pylint: disable=protected-access

    # -- reads -------------------------------------------------------------
    def _get(  # pylint: disable=too-many-return-statements
        self, path: str, query: dict[str, list[str]], state: dict[str, Any],
    ) -> tuple[int, Any]:
        rest = _repo_relative(path)
        if rest is None:
            return 404, {"message": "Not Found"}
        if rest == "":
            return 200, {"default_branch": state["default_branch"],
                         "full_name": REPOSITORY_FULL}
        if rest == "pulls":
            if state.get("malformed_listing"):
                # A 200 whose body is the wrong JSON type. This is what
                # GitHubEvidenceVerifier's `_success_json(expected_type=list)`
                # exists to reject, and it must read as an infrastructure
                # failure rather than as "no match".
                return 200, {"unexpected": "object"}
            return 200, self._list_pulls(query, state)
        if rest.startswith("pulls/") and rest.endswith("/files"):
            # Crash-window tests exercise mutation/recovery, not content risk.
            # An empty complete list is the faithful benign PR observation.
            return 200, []
        if rest.startswith("pulls/"):
            number = rest.split("/", 1)[1]
            pull = state["pulls"].get(number)
            return (200, pull) if pull is not None else (404, {"message": "Not Found"})
        if rest.startswith("branches/"):
            sha = state["branches"].get(rest.split("/", 1)[1])
            return (200, {"commit": {"sha": sha}}) if sha else (404, {"message": "Not Found"})
        if rest.startswith("contents/"):
            ref = (query.get("ref") or [state["default_branch"]])[0]
            commit = _resolve_ref(ref, state)
            if commit is None:
                return 404, {"message": "Not Found"}
            blob = state["trees"].get(commit, {}).get(rest.split("/", 1)[1])
            return (200, blob) if blob is not None else (404, {"message": "Not Found"})
        if rest == "commits":
            return 200, self._list_commits(query, state)
        if rest.startswith("commits/"):
            commit = state["commits"].get(rest.split("/", 1)[1])
            return (200, commit) if commit is not None else (404, {"message": "Not Found"})
        if rest.startswith("releases/tags/"):
            release = state["releases"].get(rest.split("/", 2)[2])
            return (200, release) if release is not None else (404, {"message": "Not Found"})
        if rest.startswith("actions/workflows/") and rest.endswith("/runs"):
            return 200, {"workflow_runs": self._list_runs(rest, query, state)}
        if rest.startswith("actions/workflows/"):
            return 200, {"id": 42, "name": "Correlated CI",
                         "path": f".github/workflows/{rest.split('/')[2]}"}
        if rest.startswith("actions/runs/"):
            run_id = rest.split("/", 2)[2]
            for run in state["workflow_runs"]:
                if str(run["id"]) == run_id:
                    return 200, run
            return 404, {"message": "Not Found"}
        return 404, {"message": "Not Found"}

    @staticmethod
    def _list_pulls(
        query: dict[str, list[str]], state: dict[str, Any],
    ) -> list[dict[str, Any]]:
        head = (query.get("head") or [""])[0]
        base = (query.get("base") or [""])[0]
        return [
            pull for pull in state["pulls"].values()
            if pull["state"] == "open"
            and (not head or pull["head"]["label"] == head)
            and (not base or pull["base"]["ref"] == base)
        ]

    @staticmethod
    def _list_commits(
        query: dict[str, list[str]], state: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """First-parent history from a ref, newest first, filtered by path.

        The path filter is applied by the provider exactly as GitHub applies it —
        a caller that asked for one path must never be handed a commit that
        touched another. The filter reads the stored commit's ``files``, which is
        internal state; what leaves this method is the abbreviated shape, so a
        candidate can be *located* here but never *proven* here.
        """
        ref = (query.get("sha") or [state["default_branch"]])[0]
        path = (query.get("path") or [""])[0]
        try:
            per_page = int((query.get("per_page") or ["30"])[0])
        except ValueError:
            per_page = 30
        commits: list[dict[str, Any]] = []
        current = _resolve_ref(ref, state)
        while current is not None and len(commits) < per_page:
            commit = state["commits"].get(current)
            if commit is None:
                break
            touched = [item["filename"] for item in commit.get("files", [])]
            if not path or path in touched:
                commits.append(_abbreviated_commit(commit))
            parents = commit.get("parents") or []
            current = parents[0]["sha"] if parents else None
        return commits

    @staticmethod
    def _list_runs(
        rest: str, query: dict[str, list[str]], state: dict[str, Any],
    ) -> list[dict[str, Any]]:
        workflow = rest.split("/")[2]
        branch = (query.get("branch") or [""])[0]
        return [
            run for run in state["workflow_runs"]
            if run["path"].endswith(f"/{workflow}")
            and (not branch or run["head_branch"] == branch)
        ]

    # -- mutations ---------------------------------------------------------
    def _mutate(  # pylint: disable=too-many-return-statements
        self, method: str, path: str, request: HttpRequest, state: dict[str, Any],
    ) -> tuple[int, Any]:
        rest = _repo_relative(path)
        body = json.loads(request.body or b"{}") if request.body else {}
        if method == "POST" and rest == "pulls":
            return self._create_pull(body, state)
        if method == "PATCH" and rest.startswith("pulls/"):
            return self._update_pull(rest.split("/", 1)[1], body, state)
        if method == "PUT" and rest.endswith("/merge"):
            return self._merge_pull(rest.split("/")[1], body, state)
        if method == "DELETE" and rest.startswith("git/refs/heads/"):
            state["branches"].pop(rest.split("/", 3)[3], None)
            return 204, None
        if method == "PUT" and rest.startswith("contents/"):
            return self._put_content(rest.split("/", 1)[1], body, state)
        if method == "POST" and rest.endswith("/dispatches"):
            return self._dispatch(rest.split("/")[2], body, state)
        if method == "POST" and rest == "releases":
            return self._create_release(body, state)
        return 404, {"message": "Not Found"}

    @staticmethod
    def _create_pull(body: dict[str, Any], state: dict[str, Any]) -> tuple[int, Any]:
        number = state["next_pull"]
        state["next_pull"] = number + 1
        head = str(body.get("head", ""))
        head_ref = head.split(":", 1)[1] if ":" in head else head
        pull = _pull_json(
            number, title=body.get("title"), body=body.get("body"),
            head_ref=head_ref,
            head_sha=state["branches"].get(head_ref, FEATURE_SHA),
            base=str(body.get("base", "")), draft=bool(body.get("draft", False)),
        )
        state["pulls"][str(number)] = pull
        return 201, pull

    @staticmethod
    def _update_pull(
        number: str, body: dict[str, Any], state: dict[str, Any],
    ) -> tuple[int, Any]:
        pull = state["pulls"].get(number)
        if pull is None:
            return 404, {"message": "Not Found"}
        for key in ("title", "body", "state"):
            if body.get(key) is not None:
                pull[key] = body[key]
        if body.get("base") is not None:
            pull["base"] = {"ref": body["base"]}
        return 200, pull

    @staticmethod
    def _merge_pull(
        number: str, body: dict[str, Any], state: dict[str, Any],
    ) -> tuple[int, Any]:
        pull = state["pulls"].get(number)
        if pull is None:
            return 404, {"message": "Not Found"}
        pull["merged"] = True
        pull["state"] = "closed"
        return 200, {"merged": True, "sha": body.get("sha"),
                     "message": "Pull Request successfully merged"}

    @staticmethod
    def _put_content(
        path: str, body: dict[str, Any], state: dict[str, Any],
    ) -> tuple[int, Any]:
        """Create a real commit, honouring the optimistic-concurrency `sha`.

        The precondition is modelled because the recovery verifier checks it: a
        provider that accepted any `sha` would let a test claim the parent state
        was verified when nothing verified it.
        """
        raw = base64.b64decode(str(body.get("content", "")), validate=True)
        branch = str(body.get("branch", state["default_branch"]))
        message = str(body.get("message", ""))
        tip = state["branches"].get(branch)
        if tip is None:
            return 404, {"message": "Not Found"}
        parent_tree = dict(state["trees"].get(tip, {}))
        existing = parent_tree.get(path)
        supplied = body.get("sha")
        if existing is None and supplied is not None:
            return 422, {"message": "sha given for a path that does not exist"}
        if existing is not None and supplied is None:
            return 422, {"message": "path already exists"}
        if existing is not None and supplied != existing["sha"]:
            return 409, {"message": "sha does not match the current blob"}

        blob = _blob(raw)
        sha = _commit_sha(tip, path, message, raw)
        state["commits"][sha] = _commit_json(
            sha, message=message, parents=[tip], files=[path],
        )
        state["trees"][sha] = {**parent_tree, path: blob}
        state["branches"][branch] = sha
        return 200, {
            "commit": {"sha": sha},
            "content": {"sha": blob["sha"], "path": path},
        }

    @staticmethod
    def _dispatch(
        workflow: str, body: dict[str, Any], state: dict[str, Any],
    ) -> tuple[int, Any]:
        run_id = state["next_run"]
        state["next_run"] = run_id + 1
        correlation = dict(body.get("inputs") or {}).get("voscus_correlation_id", "")
        state["workflow_runs"].append({
            "id": run_id, "event": "workflow_dispatch",
            "head_branch": str(body.get("ref", "")),
            "path": f".github/workflows/{workflow}",
            "display_title": f"voscus:{correlation}",
            "workflow_id": 42,
        })
        return 200, {"workflow_run_id": run_id,
                     "run_url": f"https://github.test/runs/{run_id}"}

    @staticmethod
    def _create_release(body: dict[str, Any], state: dict[str, Any]) -> tuple[int, Any]:
        identifier = state["next_release"]
        state["next_release"] = identifier + 1
        release = {
            "id": identifier, "tag_name": body.get("tag_name"),
            "target_commitish": body.get("target_commitish"),
            "draft": bool(body.get("draft", False)),
            "prerelease": bool(body.get("prerelease", False)),
            "html_url": f"https://github.test/releases/{identifier}",
        }
        state["releases"][str(body.get("tag_name"))] = release
        return 201, release


def _split(url: str) -> tuple[str, dict[str, list[str]]]:
    parsed = urlparse(url)
    return parsed.path, parse_qs(parsed.query)


def _repo_relative(path: str) -> str | None:
    prefix = f"/repos/{REPOSITORY_FULL}"
    if path == prefix:
        return ""
    if path.startswith(prefix + "/"):
        return path[len(prefix) + 1:]
    return None


def _json_response(status: int, body: Any) -> HttpResponse:
    if isinstance(body, dict):
        # A decoy the gateway's normalizers do not allowlist. If this string
        # ever reaches audit metadata, a ledger, an execution, or evidence, then
        # a raw provider body is being persisted instead of a typed safe result.
        body = {**body, "voscus_unallowlisted_field": PROVIDER_RAW_MARKER}
    payload = b"" if body is None else json.dumps(body).encode("utf-8")
    return HttpResponse(
        status_code=status,
        headers={"X-GitHub-Request-Id": "gh_req_crash_matrix"},
        body=payload,
    )


# ---------------------------------------------------------------------------
# Application composition
# ---------------------------------------------------------------------------


def gateway_config() -> GitHubGatewayConfig:
    """The server-owned gateway configuration shared by every cell."""
    return GitHubGatewayConfig.for_test(
        api_base=API_BASE,
        allowed_repositories=frozenset({REPOSITORY_FULL}),
        protected_branches=frozenset({PROTECTED_BRANCH}),
        allowed_workflows=frozenset({WORKFLOW_ID}),
        policy_path=ROOT / "policies" / "github.yaml",
    )


def quiet_server_logs() -> None:
    """Silence the request log.

    Not cosmetic: the containment requirement is that no authored content,
    token, or provider body reaches test output, and an access log is output.
    """
    logging.getLogger("werkzeug").setLevel(logging.ERROR)


def build_app(db_path: Path, provider_root: Path, workspace: Path, *,
              lose_terminal_response: bool = False):
    """Compose the real application with the file-backed provider injected."""
    quiet_server_logs()

    class MatrixConfig(Config):
        """Isolated production-shaped server configuration for one cell."""

        TESTING = True
        VOSCUS_AGENT_KEYS = {AGENT_KEY: AGENT_NAME}
        VOSCUS_OPERATOR_KEYS = {OPERATOR_KEY: "crash-matrix-operator"}
        VOSCUS_ADMIN_KEY = None
        VOSCUS_DB_PATH = str(db_path)
        VOSCUS_POLICY_PATH = str(ROOT / "policies" / "examples.yaml")
        VOSCUS_WORKSPACE_ROOT = str(workspace)
        VOSCUS_SHELL_HMAC_KEY = "h" * 32

    app = create_app(MatrixConfig)
    connection = app.config["VOSCUS_DB_SERVICE"].connection
    provider = FileBackedGitHubProvider(ProviderStore(provider_root))
    config = gateway_config()
    credential = GitHubCredential.for_test()
    app.config["VOSCUS_GITHUB_GATEWAY"] = GitHubGateway(
        connection, credential, provider, config=config,
    )
    app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = GitHubEvidenceVerifier(
        GitHubClient(credential, provider, config), config,
    )
    if lose_terminal_response:
        _install_lost_response(app)
    return app


def _install_lost_response(app) -> None:
    """Lose exactly the FIRST committed 2xx gateway response.

    One-shot on purpose: the window is a lost caller response followed by a
    replay, so the replay has to be able to observe the durable terminal result
    the caller never saw.
    """
    from flask import jsonify, request as flask_request  # local: server-only

    remaining = {"count": 1}

    @app.after_request
    def _lose(response):  # pragma: no cover - exercised over real HTTP
        if not (
            flask_request.method == "POST"
            and flask_request.path == "/github/operations"
            and 200 <= response.status_code < 300
            and remaining["count"] > 0
        ):
            return response
        remaining["count"] -= 1
        unavailable = jsonify({"error": {
            "code": "injected_api_response_outage",
            "message": "Injected response outage after durable commit",
        }})
        unavailable.status_code = 503
        return unavailable


def build_recovery_verifier(provider_root: Path) -> GitHubEvidenceVerifier:
    """A fresh read verifier over the durable provider state.

    Deliberately *not* the server's verifier instance: the reconciler runs after
    the server is stopped and joined, on its own connection and its own transport
    object, which is what a separately scheduled process would really do.
    """
    config = gateway_config()
    provider = FileBackedGitHubProvider(ProviderStore(provider_root))
    return GitHubEvidenceVerifier(
        GitHubClient(GitHubCredential.for_test(), provider, config), config,
    )


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------


@dataclass
class LiveServer:
    """A running server plus everything a cell needs to talk to it."""

    base_url: str
    db_path: Path
    provider_root: Path
    shutdown: Callable[[], None]
    store: ProviderStore = field(init=False)

    def __post_init__(self) -> None:
        self.store = ProviderStore(self.provider_root)


def start_in_thread(
    tmp_path: Path, *, lose_terminal_response: bool = False,
) -> LiveServer:
    """Serve in this process; used by every window that needs no crash."""
    db_path = tmp_path / "crash-matrix.db"
    provider_root = tmp_path / "provider"
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    holder: dict[str, Any] = {}
    ready = threading.Event()

    def serve() -> None:
        app = build_app(
            db_path, provider_root, workspace,
            lose_terminal_response=lose_terminal_response,
        )
        server = make_server("127.0.0.1", 0, app, threaded=False)
        holder["server"] = server
        holder["port"] = server.server_port
        ready.set()
        server.serve_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    if not ready.wait(30):
        raise RuntimeError("crash-matrix server did not start")

    def shutdown() -> None:
        holder["server"].shutdown()
        thread.join(15)
        if thread.is_alive():
            raise RuntimeError("crash-matrix server did not stop")

    return LiveServer(
        base_url=f"http://127.0.0.1:{holder['port']}",
        db_path=db_path, provider_root=provider_root, shutdown=shutdown,
    )


class ChildServer:
    """A server in its own OS process, so the parent can observe it die."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.db_path = tmp_path / "crash-matrix.db"
        self.provider_root = tmp_path / "provider"
        self.workspace = tmp_path / "workspace"
        self.workspace.mkdir(exist_ok=True)
        self.store = ProviderStore(self.provider_root)
        self._process: subprocess.Popen | None = None
        self._port: int | None = None
        self._log: Any = None
        self._log_path: Path | None = None

    @property
    def base_url(self) -> str:
        if self._port is None:
            raise RuntimeError("child server is not running")
        return f"http://127.0.0.1:{self._port}"

    def start(self, *, lose_terminal_response: bool = False) -> "ChildServer":
        port_file = self.tmp_path / f"port-{time.time_ns()}.txt"
        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join(
            [str(ROOT), str(ROOT / "src")]
        )
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        command = [
            sys.executable, "-m", "tests.github_crash_matrix_server",
            "--database", str(self.db_path),
            "--provider-root", str(self.provider_root),
            "--workspace", str(self.workspace),
            "--port-file", str(port_file),
        ]
        if lose_terminal_response:
            command.append("--lose-terminal-response")
        # Files, not pipes: an undrained pipe can fill and block the child, and
        # a crashed child's traceback must remain readable after it is gone.
        self._log_path = self.tmp_path / f"child-{time.time_ns()}.log"
        self._log = self._log_path.open("wb")
        # stdin is redirected too, not just stdout/stderr. Under pytest's
        # capture an inherited standard handle is not a real OS handle, so
        # Popen fails duplicating whichever one was left alone -- here p2cread,
        # raising OSError: [WinError 6]. Redirecting two of three is what made
        # this look intermittent: it trips only when the surrounding capture
        # state leaves stdin invalid. See tests/subprocess_support, which makes
        # the same guarantee for the run() call sites.
        self._process = subprocess.Popen(  # nosec B603 - fixed interpreter+module
            command, cwd=str(ROOT), env=environment,
            stdin=subprocess.DEVNULL,
            stdout=self._log, stderr=subprocess.STDOUT,
        )
        # The child imports the application, runs every migration, and binds a
        # port before it reports anything. That is a few seconds when the box is
        # idle, but this suite spawns a fresh interpreter per crash cell and the
        # repository already documents how badly Windows starves concurrent
        # pytest work. A 60s budget was empirically too tight: one run boots in
        # ~2s and the next, on a loaded machine, exceeded 60s and failed a cell
        # that has nothing to do with the product. The generous budget only
        # costs time when something is genuinely wrong, and a startup failure is
        # reported as a startup failure rather than as a crash-window defect.
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
        try:
            while time.monotonic() < deadline:
                # exists() then read_text() is two syscalls, and on Windows the
                # child can still hold the file open between them -- Windows
                # refuses the concurrent open with PermissionError rather than
                # letting the read through. Treat that exactly like "not written
                # yet" and poll again: an unreadable port file is a handshake
                # still in progress, never a crash-window result. Leaving it
                # uncaught made this surface as a rare, parametrization-roulette
                # failure in full-suite runs while passing standalone.
                try:
                    text = port_file.read_text(encoding="utf-8").strip()
                except (FileNotFoundError, PermissionError, OSError):
                    text = ""
                if text:
                    self._port = int(text)
                    return self
                if self._process.poll() is not None:
                    raise RuntimeError(
                        "crash-matrix child exited during startup: "
                        f"rc={self._process.returncode} log={self.log()[:2000]}"
                    )
                time.sleep(0.05)
        except BaseException:
            self.stop()
            raise
        log = self.log()[-2000:]
        self.stop()
        raise RuntimeError(
            f"crash-matrix child did not report a port within "
            f"{STARTUP_TIMEOUT_SECONDS}s (this is a harness/startup problem, not "
            f"a crash-window result); child log tail: {log}"
        )

    def log(self) -> str:
        """Whatever the child wrote, readable even after it died."""
        if self._log_path is None or not self._log_path.exists():
            return ""
        return self._log_path.read_text(encoding="utf-8", errors="replace")

    def wait_for_death(self, timeout: float = 60) -> int:
        """Block until the child dies of its own injected crash."""
        if self._process is None:
            raise RuntimeError("child server was never started")
        try:
            self._process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                "crash-matrix child did not die at the armed crash point"
            ) from exc
        self._port = None
        return self._process.returncode

    def stop(self) -> None:
        if self._process is None:
            return
        if self._process.poll() is None:
            self._process.kill()
            self._process.wait(timeout=30)
        if self._log is not None:
            self._log.close()
            self._log = None
        self._process = None
        self._port = None


# ---------------------------------------------------------------------------
# Clients
# ---------------------------------------------------------------------------


# The 28 cells run unscoped and sessionless, which is now a choice rather than a
# constraint. It originally was a constraint: GitHubAutomaticRecovery.
# due_candidates compared github_gateway_requests.project_id (a project SCOPE
# string) against executions/actions.project_id (a canonical lifecycle project
# UUID), so no scoped or lifecycle-linked row could ever be selected and a scoped
# matrix would have proved nothing about the automatic path. That defect is
# fixed — selection now goes through the api_project_scopes bridge — and the
# scoped path has its own end-to-end coverage in
# tests/test_github_crash_window_contract.py. The cells stay unscoped so the
# default configuration keeps its crash-window evidence; changing them would
# move that coverage rather than add any.
DEFAULT_PROJECT_SCOPE = "__default__"


def agent_client(base_url: str, project_id: str | None = None) -> VoscusClient:
    """The real SDK agent client, authenticated; unscoped unless told otherwise."""
    return VoscusClient(
        api_key=AGENT_KEY, base_url=base_url,
        default_project_id=project_id, max_retries=0,
    )


def operator_client(
    base_url: str, project_id: str | None = None,
) -> VoscusOperatorClient:
    """The real SDK operator client (named operator + owning agent credential)."""
    return VoscusOperatorClient(
        operator_key=OPERATOR_KEY, agent_api_key=AGENT_KEY, base_url=base_url,
        default_project_id=project_id, max_retries=0,
    )


@dataclass(frozen=True)
class Lifecycle:
    """A real session and run, so the mutation is project linked end to end."""

    session_id: str
    run_id: str


def start_lifecycle(
    base_url: str, project_id: str, *, key_prefix: str, db_path: Path | None = None,
) -> Lifecycle:
    """Open a session and run over the authenticated lifecycle API.

    This is what makes a request project linked end to end:
    ``GitHubGateway._claim`` sets the execution's ``project_id`` from the
    resolved lifecycle project, and the lifecycle service records the
    scope-to-UUID mapping in ``api_project_scopes`` on the way. The 28 cells do
    not use it — they are deliberately unscoped and sessionless (see
    ``DEFAULT_PROJECT_SCOPE``). It exists for the scoped reconciliation
    regressions in ``tests/test_github_crash_window_contract.py``, which need a
    row whose gateway scope and lifecycle UUID genuinely differ.
    """
    if db_path is not None:
        # Phase 2 needs the Project provisioned before the agent presents its
        # key. Written on a caller-thread connection for the same reason
        # open_db exists: the server thread's connection is thread-affine.
        provisioning = open_db(db_path)
        try:
            provision_project(
                provisioning, project_key=project_id, agent_ids=(AGENT_NAME,),
            )
        finally:
            provisioning.close()
    with agent_client(base_url, project_id) as client:
        session = client.sessions.start(
            agent_name=AGENT_NAME, idempotency_key=f"{key_prefix}-session",
        )
        run = client.runs.start(
            session=session, objective="github crash-window matrix",
            idempotency_key=f"{key_prefix}-run",
        )
    return Lifecycle(session_id=session.session_id, run_id=run.run_id)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------


def open_db(db_path: Path) -> sqlite3.Connection:
    """Open a caller-thread connection to a running or stopped server's database.

    ``voscus.db.store.connect_db`` uses plain ``sqlite3.connect``, so the server
    thread's connection is thread-affine and must never be reused here. WAL is
    already enabled on the file, which is what makes a second connection safe.
    """
    connection = sqlite3.connect(str(db_path), timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def ledger_row(connection: sqlite3.Connection, key: str) -> sqlite3.Row | None:
    """The single GitHub gateway ledger row for one operation key."""
    return connection.execute(
        "SELECT * FROM github_gateway_requests WHERE idempotency_key = ?", (key,),
    ).fetchone()


def execution_row(connection: sqlite3.Connection, execution_id: str) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM executions WHERE execution_id = ?", (execution_id,),
    ).fetchone()


def counts(connection: sqlite3.Connection) -> dict[str, int]:
    """Row counts for the governance tables a replay must never grow."""
    return {
        table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        for table in ("actions", "decisions", "escalations", "executions")
    }


# The ledger stores and compares lease expiry with this exact strftime format
# (voscus.github_gateway.idempotency._TS_FORMAT). Writing an ISO-8601 string
# here instead makes _lease_live raise inside the claim path, so the format is
# load bearing, not cosmetic.
EXPIRED_LEASE_TIMESTAMP = "2000-01-01 00:00:00"


def expire_lease(db_path: Path, key: str) -> None:
    """Age out a stranded lease so a replacement owner may fence it.

    The dead owner's row is left intact; only its expiry moves into the past,
    which is exactly what wall-clock time would have done.
    """
    connection = open_db(db_path)
    try:
        with connection:
            connection.execute(
                "UPDATE github_gateway_requests SET lease_expires_at = ? "
                "WHERE idempotency_key = ?", (EXPIRED_LEASE_TIMESTAMP, key),
            )
    finally:
        connection.close()


TERMINAL_LEDGER_TRIGGER = "voscus_crash_matrix_block_succeeded"


def install_terminal_ledger_trigger(db_path: Path) -> None:
    """Reject only the final ``status='succeeded'`` gateway-ledger write.

    A real database boundary, not a patched method. It fires *after*
    ``complete_execution`` and both success audit events have been written inside
    the gateway's terminal transaction, so the rollback it forces is the exact
    partial-terminal-persistence case the audit asks about.
    """
    connection = open_db(db_path)
    try:
        with connection:
            connection.execute(
                f"CREATE TRIGGER {TERMINAL_LEDGER_TRIGGER} "
                "BEFORE UPDATE OF status ON github_gateway_requests "
                "WHEN NEW.status = 'succeeded' "
                "BEGIN SELECT RAISE(ABORT, 'injected terminal ledger failure'); END"
            )
    finally:
        connection.close()


def drop_terminal_ledger_trigger(db_path: Path) -> None:
    connection = open_db(db_path)
    try:
        with connection:
            connection.execute(f"DROP TRIGGER IF EXISTS {TERMINAL_LEDGER_TRIGGER}")
    finally:
        connection.close()


def terminal_ledger_trigger_installed(db_path: Path) -> bool:
    connection = open_db(db_path)
    try:
        return connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?",
            (TERMINAL_LEDGER_TRIGGER,),
        ).fetchone()[0] > 0
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# The operation registry
# ---------------------------------------------------------------------------


CONTENT_PATH = "docs/notes.md"
CONTENT_BYTES = b"crash matrix content\n"
CONTENT_SHA256 = hashlib.sha256(CONTENT_BYTES).hexdigest()
RELEASE_TAG = "rel-1"
DELETE_TARGET = "stale"
PR_TITLE = "Crash matrix pull"
PR_BODY = "Crash matrix body"
UPDATED_TITLE = "Crash matrix updated title"
UPDATED_BODY = "Crash matrix updated body"
WORKFLOW_INPUT_SECRET = "workflow-input-value-must-not-persist"  # nosec B105


@dataclass(frozen=True)
class OperationCase:
    """One matrix row: what to send, what must happen, and what must be linked."""

    operation: str
    decision: str
    build: Callable[[], Any]
    mutation: tuple[str, str]
    reference_suffix: Callable[[dict[str, Any]], str]
    assert_effect: Callable[[dict[str, Any]], None]
    correlation_after_ambiguous: bool
    # How strongly this operation's recovery evidence ties the observed state to
    # the operation, and therefore whether the scheduled sweep may resolve it.
    # Only a server-owned correlation can: everything else describes state that
    # someone else could equally have produced, so it is recorded for a named
    # operator while the row stays UNKNOWN.
    attribution: str
    resolves_automatically: bool


def _pull_number(state: dict[str, Any], *, exclude: set[str] = frozenset()) -> int:
    numbers = sorted(int(n) for n in state["pulls"] if n not in exclude)
    if len(numbers) != 1:
        raise AssertionError(f"expected exactly one pull request, found {numbers}")
    return numbers[0]


def _effect_create_pull(state: dict[str, Any]) -> None:
    number = _pull_number(state)
    pull = state["pulls"][str(number)]
    # The exact head/base/draft/content-digest state the audit requires.
    assert pull["head"]["ref"] == FEATURE_BRANCH, pull
    assert pull["head"]["sha"] == FEATURE_SHA, pull
    assert pull["base"]["ref"] == WORKING_BRANCH, pull
    assert pull["draft"] is False, pull
    assert hashlib.sha256(pull["title"].encode()).hexdigest() == hashlib.sha256(
        PR_TITLE.encode()).hexdigest(), pull
    assert hashlib.sha256(pull["body"].encode()).hexdigest() == hashlib.sha256(
        PR_BODY.encode()).hexdigest(), pull


def _effect_update_pull(state: dict[str, Any]) -> None:
    pull = state["pulls"]["101"]
    # Every requested changed field, and a pre-state that differed from it, so
    # the cell proves a change rather than a coincidence.
    assert pull["title"] == UPDATED_TITLE, pull
    assert pull["body"] == UPDATED_BODY, pull
    assert pull["base"]["ref"] == WORKING_BRANCH, pull


def _effect_merge_pull(state: dict[str, Any]) -> None:
    pull = state["pulls"]["102"]
    assert pull["merged"] is True, pull
    # Bound to the expected head SHA, not merely "merged".
    assert pull["head"]["sha"] == FEATURE_SHA, pull


def _effect_delete_branch(state: dict[str, Any]) -> None:
    assert DELETE_TARGET not in state["branches"], state["branches"]
    assert PROTECTED_BRANCH in state["branches"], state["branches"]


def _effect_update_content(state: dict[str, Any]) -> None:
    tip = state["branches"][WORKING_BRANCH]
    blob = state["trees"][tip][CONTENT_PATH]
    decoded = base64.b64decode(blob["content"], validate=True)
    assert hashlib.sha256(decoded).hexdigest() == CONTENT_SHA256, blob
    # One commit, on top of the seeded state, touching exactly this path.
    commit = state["commits"][tip]
    assert [item["filename"] for item in commit["files"]] == [CONTENT_PATH], commit
    parents = [item["sha"] for item in commit["parents"]]
    assert parents == [WORKING_SHA], commit
    assert state["trees"][WORKING_SHA][CONTENT_PATH]["sha"] == SEED_CONTENT_SHA


def _effect_create_release(state: dict[str, Any]) -> None:
    release = state["releases"][RELEASE_TAG]
    assert release["tag_name"] == RELEASE_TAG, release
    assert release["target_commitish"] == PROTECTED_BRANCH, release
    assert release["draft"] is False, release
    assert release["prerelease"] is False, release


def _effect_trigger_workflow(state: dict[str, Any]) -> None:
    runs = state["workflow_runs"]
    assert len(runs) == 1, runs
    run = runs[0]
    assert run["event"] == "workflow_dispatch", run
    assert run["head_branch"] == WORKING_BRANCH, run
    assert run["path"].endswith(f"/{WORKFLOW_ID}"), run
    # The server-owned correlation contract: the run title carries the token the
    # server minted, which is what makes a lost dispatch response recoverable.
    assert run["display_title"].startswith("voscus:vc_"), run
    assert len(run["display_title"]) == len("voscus:vc_") + 64, run


CASES: dict[str, OperationCase] = {
    "github.create_pull_request": OperationCase(
        operation="github.create_pull_request",
        decision="WARN",
        build=lambda: CreatePullRequest(
            owner=OWNER, repository=REPOSITORY, title=PR_TITLE, body=PR_BODY,
            head=FEATURE_BRANCH, base=WORKING_BRANCH, draft=False,
            expected_head_sha=FEATURE_SHA,
        ),
        mutation=("POST", "/pulls"),
        reference_suffix=lambda state: f"pull/{_pull_number(state)}",
        assert_effect=_effect_create_pull,
        correlation_after_ambiguous=False,
        # A verified-empty preflight then exactly one match is a
        # transition across this operation's window -- not proof of who
        # opened the pull request.
        attribution="preflight_transition",
        resolves_automatically=False,
    ),
    "github.update_pull_request": OperationCase(
        operation="github.update_pull_request",
        decision="WARN",
        build=lambda: UpdatePullRequest(
            owner=OWNER, repository=REPOSITORY, pull_number=101,
            title=UPDATED_TITLE, body=UPDATED_BODY,
        ),
        mutation=("PATCH", "/pulls/101"),
        reference_suffix=lambda _state: "pull/101",
        assert_effect=_effect_update_pull,
        correlation_after_ambiguous=False,
        # PATCH /pulls/{n} has no carrier for a server-owned token except
        # the caller's own title and body, so the requested fields on the
        # observed head are the only evidence that exists.
        attribution="final_state_only",
        resolves_automatically=False,
    ),
    "github.merge_pull_request": OperationCase(
        operation="github.merge_pull_request",
        decision="WARN",
        build=lambda: MergePullRequest(
            owner=OWNER, repository=REPOSITORY, pull_number=102,
            merge_method="squash", expected_head_sha=FEATURE_SHA,
        ),
        mutation=("PUT", "/pulls/102/merge"),
        reference_suffix=lambda _state: "pull/102",
        assert_effect=_effect_merge_pull,
        correlation_after_ambiguous=False,
        attribution="preflight_transition",
        resolves_automatically=False,
    ),
    "github.delete_branch": OperationCase(
        operation="github.delete_branch",
        decision="ESCALATE",
        build=lambda: DeleteBranch(
            owner=OWNER, repository=REPOSITORY, branch=DELETE_TARGET,
            expected_sha=STALE_SHA,
        ),
        mutation=("DELETE", f"/git/refs/heads/{DELETE_TARGET}"),
        reference_suffix=lambda _state: f"branch/{DELETE_TARGET}",
        assert_effect=_effect_delete_branch,
        correlation_after_ambiguous=False,
        attribution="preflight_transition",
        resolves_automatically=False,
    ),
    "github.update_repository_content": OperationCase(
        operation="github.update_repository_content",
        decision="WARN",
        build=lambda: UpdateRepositoryContent(
            owner=OWNER, repository=REPOSITORY, path=CONTENT_PATH,
            branch=WORKING_BRANCH, message="crash matrix content update",
            content=CONTENT_BYTES, expected_sha=SEED_CONTENT_SHA,
        ),
        mutation=("PUT", f"/contents/{CONTENT_PATH}"),
        # The reference names the verified COMMIT, not the branch: the safe
        # descriptor has no other field that can carry it into the audit.
        reference_suffix=lambda state: (
            f"contents/{CONTENT_PATH}@{state['branches'][WORKING_BRANCH]}"
        ),
        assert_effect=_effect_update_content,
        correlation_after_ambiguous=True,
        # The correlation is minted before dispatch, so it survives a
        # lost response -- which is what makes this one attributable.
        attribution="operation_correlated",
        resolves_automatically=True,
    ),
    "github.create_release": OperationCase(
        operation="github.create_release",
        decision="ESCALATE",
        build=lambda: CreateRelease(
            owner=OWNER, repository=REPOSITORY, tag_name=RELEASE_TAG,
            target_commitish=PROTECTED_BRANCH, draft=False, prerelease=False,
        ),
        mutation=("POST", "/releases"),
        reference_suffix=lambda _state: f"release/{RELEASE_TAG}",
        assert_effect=_effect_create_release,
        correlation_after_ambiguous=False,
        # The preflight refuses only a KNOWN duplicate tag, so absence was
        # never proven and an identical pre-existing release is
        # indistinguishable from this one.
        attribution="final_state_only",
        resolves_automatically=False,
    ),
    "github.trigger_workflow": OperationCase(
        operation="github.trigger_workflow",
        decision="WARN",
        build=lambda: TriggerWorkflow(
            owner=OWNER, repository=REPOSITORY, workflow_id=WORKFLOW_ID,
            ref=WORKING_BRANCH, inputs={"mode": WORKFLOW_INPUT_SECRET},
        ),
        mutation=("POST", f"/actions/workflows/{WORKFLOW_ID}/dispatches"),
        reference_suffix=lambda state: f"workflow-run/{state['workflow_runs'][0]['id']}",
        assert_effect=_effect_trigger_workflow,
        # Workflow dispatch is the one operation whose correlation is server
        # minted BEFORE dispatch, so it survives a lost response.
        correlation_after_ambiguous=True,
        attribution="operation_correlated",
        resolves_automatically=True,
    ),
}

if set(CASES) != set(GITHUB_CRASH_OPERATIONS):
    raise AssertionError("every crash-matrix operation needs exactly one case")


# ---------------------------------------------------------------------------
# Shared assertions
# ---------------------------------------------------------------------------


def assert_provider_mutations(store: ProviderStore, case: OperationCase, expected: int) -> None:
    """Exactly ``expected`` provider mutations, and none of any other shape."""
    mutations = store.mutations()
    method, suffix = case.mutation
    matching = [
        call for call in mutations
        if call[0] == method and urlparse(call[1]).path.endswith(suffix)
    ]
    assert len(matching) == expected, (
        f"{case.operation}: expected {expected} provider mutation(s), "
        f"observed {mutations}"
    )
    assert len(mutations) == expected, (
        f"{case.operation}: unexpected extra provider mutations {mutations}"
    )


def assert_recovery_reads_are_get_only(
    store: ProviderStore, *, since: int, max_reads: int = 8,
) -> None:
    """Everything the recovery path touched was a bounded, read-only query."""
    reads = store.calls()[since:]
    assert reads, "recovery performed no provider read at all"
    offending = [call for call in reads if call[0] != "GET"]
    assert not offending, f"recovery issued non-GET provider calls: {offending}"
    assert len(reads) <= max_reads, f"recovery reads were unbounded: {reads}"


def assert_linkage(
    row: Mapping[str, Any], case: OperationCase, *, project_id: str,
    expect_correlation: bool,
) -> None:
    """Exact operation-appropriate linkage, allowing only legitimate nulls.

    Requiring every column to be non-null would be wrong: a WARN operation has no
    approval, and an operation whose response was lost may legitimately have no
    external correlation. Both an unexpected null and an unexpected value fail.
    """
    assert row["principal_id"] == AGENT_NAME, dict(row)
    assert row["project_id"] == project_id, dict(row)
    assert row["repository"] == REPOSITORY_FULL, dict(row)
    assert row["operation"] == case.operation.removeprefix("github."), dict(row)
    for column in ("action_id", "decision_id", "execution_id"):
        assert row[column], f"{case.operation}: {column} must be linked, got {dict(row)}"
    expect_approval = case.decision == "ESCALATE"
    assert bool(row["approval_id"]) is expect_approval, (
        f"{case.operation}: approval linkage should be {expect_approval}: {dict(row)}"
    )
    assert bool(row["external_correlation_id"]) is expect_correlation, (
        f"{case.operation}: external correlation should be {expect_correlation}: "
        f"{dict(row)}"
    )


def assert_execution_linked(
    connection: sqlite3.Connection, row: Mapping[str, Any], case: OperationCase,
) -> None:
    """The gateway ledger row and its execution agree on every shared identity."""
    execution = execution_row(connection, row["execution_id"])
    assert execution is not None, "gateway ledger references a missing execution"
    assert execution["action_id"] == row["action_id"], dict(execution)
    assert execution["decision_id"] == row["decision_id"], dict(execution)
    if case.decision == "ESCALATE":
        assert execution["approval_id"] == row["approval_id"], dict(execution)
    action = connection.execute(
        "SELECT agent_id FROM actions WHERE action_id = ?", (row["action_id"],),
    ).fetchone()
    assert action is not None and action["agent_id"] == row["principal_id"]


_FORBIDDEN_MATERIAL = (
    PROVIDER_TOKEN,
    WORKFLOW_INPUT_SECRET,
    CONTENT_BYTES.decode().strip(),
    PROVIDER_RAW_MARKER,
)


def assert_no_sensitive_material(
    connection: sqlite3.Connection, operation_key: str, *extra: str,
) -> None:
    """No secret, authored content, token, raw provider body, or raw key persists.

    The gateway ledger's own ``idempotency_key`` column is excluded on purpose:
    that column *is* the key, by design. What must never happen is the key, the
    provider token, authored content, a workflow input value, or a raw provider
    message turning up in audit metadata, recovery evidence, safe results,
    observed effects, or an action payload.
    """
    stored_key = connection.execute(
        "SELECT COUNT(*) FROM github_gateway_requests WHERE idempotency_key = ?",
        (operation_key,),
    ).fetchone()[0]
    assert stored_key == 1, "the sweep must be checking a key that is really in play"
    blobs: list[str] = []
    for statement in (
        "SELECT metadata_json FROM audit_log",
        "SELECT safe_result_json FROM github_gateway_requests",
        "SELECT external_state_evidence_json FROM github_gateway_requests",
        "SELECT observed_effects_json FROM executions",
        "SELECT result_summary FROM executions",
        "SELECT metadata_json FROM executions",
        "SELECT payload_json FROM actions",
    ):
        blobs.extend(
            str(value[0]) for value in connection.execute(statement).fetchall()
            if value[0] is not None
        )
    haystack = "\n".join(blobs)
    for needle in (*_FORBIDDEN_MATERIAL, operation_key, *extra):
        assert needle not in haystack, (
            f"sensitive material leaked into persisted state: {needle!r}"
        )


def assert_key_recorded_only_as_digest(
    connection: sqlite3.Connection, operation_key: str, *, resolved: bool,
) -> None:
    """The raw operation key never appears; where recorded, only as a digest.

    The two halves are deliberately not one assertion. The raw key must be absent
    from every audit row unconditionally. The DIGEST is written only by a path
    that actually resolves an operation, so requiring it when the sweep correctly
    refused to attribute one would assert the opposite of the behaviour under
    test.
    """
    metadata = "\n".join(
        str(value[0]) for value in connection.execute(
            "SELECT metadata_json FROM audit_log").fetchall()
        if value[0] is not None
    )
    assert operation_key not in metadata
    if resolved:
        assert hashlib.sha256(operation_key.encode()).hexdigest() in metadata


def evidence(row: Mapping[str, Any]) -> dict[str, Any]:
    """Parse the ledger's safe external-state evidence."""
    raw = row["external_state_evidence_json"]
    return json.loads(raw) if raw else {}

