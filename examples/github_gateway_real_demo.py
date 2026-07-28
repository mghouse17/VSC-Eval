"""Resumable real-network demonstration for the governed GitHub gateway.

This entry point is intentionally separate from ``github_gateway_demo.py``.  It
uses ``gh`` only for disposable-repository setup and read-only verification; PR
creation and merging always pass through ``GitHubGateway``.

The script is fail-closed.  It will not make a remote change until the gateway
token, an authenticated ``gh`` session, the allowlist, and the protected-main
configuration have all been verified.  It never deletes the remote repository.
"""

# pylint: disable=too-many-lines

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import quote, urlparse

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from voscus.agent_runtime import ApprovalWaiter, ExecutionRejectedError  # noqa: E402
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.service import DatabaseService  # noqa: E402
from voscus.db.store import connect_db, initialize_db  # noqa: E402
from voscus.github_gateway import (  # noqa: E402
    CreatePullRequest,
    GitHubCredential,
    GitHubGateway,
    GitHubGatewayConfig,
    IdempotencyConflictError,
    MergePullRequest,
)
from voscus.transport import HttpRequest, HttpResponse, HttpxTransport  # noqa: E402
# pylint: enable=wrong-import-position

DEFAULT_REPOSITORY = "voscus-github-gateway-demo"
DEFAULT_FEATURE_BRANCH = "codex/demo-change"
PURPOSE = "disposable Voscus GitHub Gateway demonstration"
DESCRIPTION = "Disposable public repository for the Voscus GitHub Gateway demonstration."
TOPIC = "voscus-github-gateway-demo"
README_PATH = "README.md"
DEMO_PATH = "demo-change.txt"
README_TEXT = """# Voscus GitHub Gateway Demo

This public repository contains disposable content used only to demonstrate the
Voscus GitHub Gateway. It contains no Voscus source code, credentials, internal
documentation, or private project data.
"""
DEMO_TEXT = """This harmless change exists only for the Voscus GitHub Gateway demo.
"""
PR_TITLE = "Voscus GitHub Gateway disposable demo change"
PR_MARKER = "<!-- voscus-github-gateway-disposable-demo -->"
PR_BODY = (
    f"{PR_MARKER}\n\n"
    "Harmless disposable change created for the real Voscus GitHub Gateway demo."
)
CREATE_CONFIRMATION = "CREATE PUBLIC DEMO"
AGENT = ActorIdentity(actor_type="agent", actor_id="real-github-demo-agent")


class DemoSafetyError(RuntimeError):
    """A fail-closed demo precondition or remote-state error."""


class SafeReporter:
    """Print and retain lines only after checking that they do not contain the token."""

    def __init__(self, token: str, *, output: Callable[[str], None] = print) -> None:
        self._token = token
        self._output = output
        self.lines: list[str] = []

    def emit(self, line: str = "") -> None:
        text = str(line)
        if self._token and self._token in text:
            raise DemoSafetyError("refusing to print a line containing the GitHub token")
        self.lines.append(text)
        self._output(text)


class GhClient:
    """Small ``gh`` adapter for setup and verification; never accepts a token."""

    def __init__(self, *, executable: str = "gh") -> None:
        self._executable = executable

    def authenticated_login(self) -> str:
        status = self._run(["auth", "status"], operation="check gh authentication")
        if status.returncode != 0:
            raise DemoSafetyError(
                "gh authentication is unavailable; run `gh auth login -h github.com`"
            )
        result = self.json("user")
        login = result.get("login") if isinstance(result, dict) else None
        if not isinstance(login, str) or not login:
            raise DemoSafetyError("gh did not return an authenticated GitHub login")
        return login

    def json(
        self,
        endpoint: str,
        *,
        method: str = "GET",
        payload: Mapping[str, Any] | None = None,
        allow_404: bool = False,
    ) -> Any:
        args = ["api", "--method", method, endpoint]
        input_text = None
        if payload is not None:
            args.extend(["--input", "-"])
            input_text = json.dumps(payload)
        result = self._run(args, operation=f"{method} GitHub API resource", input_text=input_text)
        if result.returncode != 0:
            if allow_404 and "HTTP 404" in result.stderr:
                return None
            raise DemoSafetyError(
                f"gh could not {method} the required GitHub resource "
                f"(exit code {result.returncode})"
            )
        if not result.stdout.strip():
            return None
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise DemoSafetyError("gh returned an invalid JSON response") from exc

    def create_public_repository(self, full_name: str) -> None:
        result = self._run(
            [
                "repo", "create", full_name, "--public", "--description", DESCRIPTION,
                "--disable-issues", "--disable-wiki",
            ],
            operation="create the disposable public repository",
        )
        if result.returncode != 0:
            raise DemoSafetyError(
                f"gh could not create the disposable repository (exit code {result.returncode})"
            )

    def _run(
        self, args: list[str], *, operation: str, input_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [self._executable, *args],
                input=input_text,
                capture_output=True,
                text=True,
                check=False,
                stdin=None if input_text is not None else subprocess.DEVNULL,
            )
        except FileNotFoundError as exc:
            raise DemoSafetyError("gh CLI is not installed or not on PATH") from exc
        except OSError as exc:
            raise DemoSafetyError(f"could not {operation}") from exc


class RecordingTransport:
    """Record only HTTP method/path and own exactly one underlying close."""

    def __init__(self, transport: HttpxTransport) -> None:
        self._transport = transport
        self.calls: list[tuple[str, str]] = []
        self.close_count = 0

    def send(self, request: HttpRequest) -> HttpResponse:
        parsed = urlparse(request.url)
        self.calls.append((request.method.upper(), parsed.path))
        return self._transport.send(request)

    def close(self) -> None:
        self.close_count += 1
        if self.close_count != 1:
            raise DemoSafetyError("transport was closed more than once")
        self._transport.close()

    def count(self, method: str, path_suffix: str) -> int:
        expected_method = method.upper()
        return sum(
            call_method == expected_method and path.endswith(path_suffix)
            for call_method, path in self.calls
        )


@dataclass(frozen=True)
class DemoConfig:
    """Validated demo-only environment configuration."""

    owner: str
    repository: str
    feature_branch: str
    operator_action: str | None
    token: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repository}"

    @classmethod
    def from_environment(
        cls, environ: Mapping[str, str] | None = None
    ) -> "DemoConfig":
        environ = os.environ if environ is None else environ
        owner = environ.get("VOSCUS_DEMO_GITHUB_OWNER", "").strip()
        repository = environ.get(
            "VOSCUS_DEMO_GITHUB_REPOSITORY", DEFAULT_REPOSITORY
        ).strip()
        feature = environ.get(
            "VOSCUS_DEMO_GITHUB_FEATURE_BRANCH", DEFAULT_FEATURE_BRANCH
        ).strip()
        operator_action = environ.get("VOSCUS_DEMO_OPERATOR_ACTION", "").strip() or None
        token = environ.get("VOSCUS_GITHUB_TOKEN", "")

        if not owner:
            raise DemoSafetyError("VOSCUS_DEMO_GITHUB_OWNER is required")
        if repository != DEFAULT_REPOSITORY:
            raise DemoSafetyError(
                f"VOSCUS_DEMO_GITHUB_REPOSITORY must be {DEFAULT_REPOSITORY!r}"
            )
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", owner):
            raise DemoSafetyError("VOSCUS_DEMO_GITHUB_OWNER is malformed")
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", feature) or ".." in feature:
            raise DemoSafetyError("VOSCUS_DEMO_GITHUB_FEATURE_BRANCH is malformed")
        if operator_action not in {None, "approve", "reject"}:
            raise DemoSafetyError(
                "VOSCUS_DEMO_OPERATOR_ACTION must be approve or reject when set"
            )
        if not token.strip():
            raise DemoSafetyError("VOSCUS_GITHUB_TOKEN is required")

        allowed = {
            item.strip()
            for item in environ.get("VOSCUS_GITHUB_ALLOWED_REPOSITORIES", "").split(",")
            if item.strip()
        }
        full_name = f"{owner}/{repository}"
        if full_name not in allowed:
            raise DemoSafetyError(
                "VOSCUS_GITHUB_ALLOWED_REPOSITORIES must contain the exact demo repository"
            )
        protected = {
            item.strip()
            for item in environ.get(
                "VOSCUS_GITHUB_PROTECTED_BRANCHES", "main,master"
            ).split(",")
            if item.strip()
        }
        if "main" not in protected:
            raise DemoSafetyError("main must be listed in VOSCUS_GITHUB_PROTECTED_BRANCHES")
        return cls(owner, repository, feature, operator_action, token)


@dataclass(frozen=True)
class RemoteState:
    """Fully inspected disposable repository state."""

    exists: bool
    topics_ready: bool = False
    main_sha: str | None = None
    main_paths: frozenset[str] = frozenset()
    feature_sha: str | None = None
    feature_paths: frozenset[str] = frozenset()
    feature_content_matches: bool = False
    protection_ready: bool = False
    pull_request: Mapping[str, Any] | None = None

    @property
    def merged(self) -> bool:
        return bool(self.pull_request and self.pull_request.get("merged_at"))


def require_creation_confirmation(
    config: DemoConfig,
    reporter: SafeReporter,
    *,
    input_fn: Callable[[str], str] = input,
) -> None:
    """Display the required public-repository summary and demand an exact phrase."""
    reporter.emit(f"Owner: {config.owner}")
    reporter.emit(f"Repository: {config.repository}")
    reporter.emit("Visibility: public")
    reporter.emit(f"Purpose: {PURPOSE}")
    response = input_fn(f"Type {CREATE_CONFIRMATION} to continue: ")
    if response != CREATE_CONFIRMATION:
        raise DemoSafetyError("repository creation was not explicitly confirmed")


def canonical_pr_url(owner: str, repository: str, number: int, candidate: str | None) -> str:
    """Return a canonical GitHub PR URL only when the upstream candidate is equivalent."""
    canonical = f"https://github.com/{owner}/{repository}/pull/{number}"
    if candidate is None:
        return canonical
    parsed = urlparse(candidate)
    expected_path = f"/{owner}/{repository}/pull/{number}"
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path.rstrip("/") != expected_path
    ):
        raise DemoSafetyError("GitHub returned an unexpected pull-request URL")
    return canonical


def deterministic_key(config: DemoConfig, operation: str, remote_identity: str) -> str:
    material = f"{config.full_name}|{operation}|{remote_identity}".encode("utf-8")
    return f"real-demo-{operation}-{hashlib.sha256(material).hexdigest()[:24]}"


def _repo_endpoint(config: DemoConfig, suffix: str = "") -> str:
    base = f"repos/{quote(config.owner)}/{quote(config.repository)}"
    return f"{base}{suffix}"


def _tree_paths(gh: GhClient, config: DemoConfig, ref: str) -> frozenset[str]:
    data = gh.json(_repo_endpoint(config, f"/git/trees/{quote(ref, safe='')}?recursive=1"))
    tree = data.get("tree", []) if isinstance(data, dict) else []
    paths = {
        item.get("path")
        for item in tree
        if isinstance(item, dict) and item.get("type") == "blob"
    }
    if not all(isinstance(path, str) for path in paths):
        raise DemoSafetyError("GitHub returned an invalid repository tree")
    return frozenset(paths)


def _content_text(gh: GhClient, config: DemoConfig, path: str, ref: str) -> str | None:
    data = gh.json(
        _repo_endpoint(
            config,
            f"/contents/{quote(path, safe='')}?ref={quote(ref, safe='')}",
        ),
        allow_404=True,
    )
    if data is None:
        return None
    encoded = data.get("content") if isinstance(data, dict) else None
    if not isinstance(encoded, str):
        raise DemoSafetyError("GitHub returned invalid repository content")
    try:
        return base64.b64decode(encoded.replace("\n", ""), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise DemoSafetyError("GitHub returned undecodable repository content") from exc


def _protection_matches(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    reviews = value.get("required_pull_request_reviews")
    admins = value.get("enforce_admins")
    force = value.get("allow_force_pushes")
    deletions = value.get("allow_deletions")
    return (
        isinstance(reviews, dict)
        and reviews.get("required_approving_review_count") == 0
        and isinstance(admins, dict)
        and admins.get("enabled") is True
        and isinstance(force, dict)
        and force.get("enabled") is False
        and isinstance(deletions, dict)
        and deletions.get("enabled") is False
        and value.get("required_status_checks") is None
    )


def inspect_remote_state(gh: GhClient, config: DemoConfig) -> RemoteState:
    """Inspect all security-relevant remote state without mutating it."""
    repo = gh.json(_repo_endpoint(config), allow_404=True)
    if repo is None:
        return RemoteState(exists=False)
    if not isinstance(repo, dict):
        raise DemoSafetyError("GitHub returned invalid repository metadata")
    if (
        repo.get("full_name") != config.full_name
        or repo.get("private") is not False
        or repo.get("visibility") != "public"
        or repo.get("description") != DESCRIPTION
        or repo.get("default_branch") != "main"
    ):
        raise DemoSafetyError(
            "the existing same-name repository is not the intended disposable public demo"
        )

    topics_data = gh.json(_repo_endpoint(config, "/topics"))
    topics = topics_data.get("names", []) if isinstance(topics_data, dict) else []
    if not isinstance(topics, list) or any(not isinstance(item, str) for item in topics):
        raise DemoSafetyError("GitHub returned invalid repository topics")
    if set(topics) not in (set(), {TOPIC}):
        raise DemoSafetyError("the disposable repository has unexpected topics")

    branch = gh.json(_repo_endpoint(config, "/branches/main"), allow_404=True)
    main_sha = None
    main_paths: frozenset[str] = frozenset()
    if branch is not None:
        main_sha = branch.get("commit", {}).get("sha")
        if not isinstance(main_sha, str):
            raise DemoSafetyError("GitHub returned an invalid main branch")
        main_paths = _tree_paths(gh, config, "main")
        allowed_main = {README_PATH, DEMO_PATH}
        if not main_paths.issubset(allowed_main):
            raise DemoSafetyError("the disposable repository contains unexpected main files")
        readme = _content_text(gh, config, README_PATH, "main")
        if README_PATH in main_paths and readme != README_TEXT:
            raise DemoSafetyError("the disposable README does not match the expected content")
        if (
            DEMO_PATH in main_paths
            and _content_text(gh, config, DEMO_PATH, "main") != DEMO_TEXT
        ):
            raise DemoSafetyError("main has unexpected demo content")

    feature = gh.json(
        _repo_endpoint(config, f"/branches/{quote(config.feature_branch, safe='')}"),
        allow_404=True,
    )
    feature_sha = None
    feature_paths: frozenset[str] = frozenset()
    content_matches = False
    feature_commit: Mapping[str, Any] | None = None
    if feature is not None:
        feature_sha = feature.get("commit", {}).get("sha")
        if not isinstance(feature_sha, str):
            raise DemoSafetyError("GitHub returned an invalid feature branch")
        feature_paths = _tree_paths(gh, config, config.feature_branch)
        if feature_paths not in (
            frozenset({README_PATH}),
            frozenset({README_PATH, DEMO_PATH}),
        ):
            raise DemoSafetyError("the feature branch contains unexpected content")
        content_matches = DEMO_PATH in feature_paths and (
            _content_text(gh, config, DEMO_PATH, config.feature_branch) == DEMO_TEXT
        )
        if DEMO_PATH in feature_paths and not content_matches:
            raise DemoSafetyError("the feature branch demo content does not match")
        if content_matches:
            candidate_commit = gh.json(
                _repo_endpoint(config, f"/commits/{quote(feature_sha, safe='')}")
            )
            if not isinstance(candidate_commit, dict):
                raise DemoSafetyError("GitHub returned invalid demo commit metadata")
            message = candidate_commit.get("commit", {}).get("message")
            if message != "Add harmless disposable gateway demo change":
                raise DemoSafetyError("the feature branch has an unexpected demo commit")
            feature_commit = candidate_commit

    pulls = gh.json(
        _repo_endpoint(
            config,
            f"/pulls?state=all&head={quote(config.owner + ':' + config.feature_branch)}"
            "&base=main&per_page=100",
        )
    )
    if not isinstance(pulls, list):
        raise DemoSafetyError("GitHub returned an invalid pull-request list")
    related = [
        pr for pr in pulls
        if isinstance(pr, dict)
        and pr.get("head", {}).get("ref") == config.feature_branch
        and pr.get("base", {}).get("ref") == "main"
    ]
    matching = [
        pr for pr in related
        if pr.get("title") == PR_TITLE and pr.get("body") == PR_BODY
    ]
    if related and len(matching) != len(related):
        raise DemoSafetyError("the feature branch has an unexpected pull request")
    if len(matching) > 1:
        raise DemoSafetyError("multiple matching demo pull requests exist")
    if matching and matching[0].get("state") == "closed" and not matching[0].get("merged_at"):
        raise DemoSafetyError("the matching demo pull request is closed without being merged")
    is_merged = bool(matching and matching[0].get("merged_at"))
    if feature_commit is not None and not is_merged:
        parents = feature_commit.get("parents")
        if (
            not isinstance(parents, list)
            or len(parents) != 1
            or parents[0].get("sha") != main_sha
        ):
            raise DemoSafetyError("the demo commit is not based directly on the inspected main")

    protection = gh.json(
        _repo_endpoint(config, "/branches/main/protection"), allow_404=True
    ) if main_sha else None
    if protection is not None and not _protection_matches(protection):
        raise DemoSafetyError("main has unexpected branch-protection settings")

    return RemoteState(
        exists=True,
        topics_ready=set(topics) == {TOPIC},
        main_sha=main_sha,
        main_paths=main_paths,
        feature_sha=feature_sha,
        feature_paths=feature_paths,
        feature_content_matches=content_matches,
        protection_ready=protection is not None,
        pull_request=matching[0] if matching else None,
    )


def _put_content(
    gh: GhClient,
    config: DemoConfig,
    *,
    path: str,
    content: str,
    message: str,
    branch: str | None = None,
) -> None:
    payload: dict[str, Any] = {
        "message": message,
        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
    }
    if branch is not None:
        payload["branch"] = branch
    gh.json(_repo_endpoint(config, f"/contents/{quote(path, safe='')}"), method="PUT",
            payload=payload)


def ensure_repository_setup(
    gh: GhClient,
    config: DemoConfig,
    reporter: SafeReporter,
    *,
    input_fn: Callable[[str], str] = input,
) -> RemoteState:
    """Converge one freshly inspected, exact disposable setup step at a time."""
    for _attempt in range(8):
        state = inspect_remote_state(gh, config)
        if not state.exists:
            require_creation_confirmation(config, reporter, input_fn=input_fn)
            gh.create_public_repository(config.full_name)
            reporter.emit("setup.repository=created")
            continue
        if not state.topics_ready:
            gh.json(_repo_endpoint(config, "/topics"), method="PUT", payload={"names": [TOPIC]})
            reporter.emit("setup.topic=configured")
            continue
        if state.main_sha is None:
            _put_content(
                gh, config, path=README_PATH, content=README_TEXT,
                message="Initialize disposable Voscus GitHub Gateway demo",
            )
            reporter.emit("setup.main=initialized")
            continue
        if state.main_paths == frozenset():
            raise DemoSafetyError("main exists without the expected disposable README")
        if state.main_paths == frozenset({README_PATH, DEMO_PATH}):
            if state.merged:
                return state
            raise DemoSafetyError("main contains the demo change without a matching merged PR")
        if state.feature_sha is None:
            gh.json(
                _repo_endpoint(config, "/git/refs"),
                method="POST",
                payload={"ref": f"refs/heads/{config.feature_branch}", "sha": state.main_sha},
            )
            reporter.emit("setup.feature_branch=created")
            continue
        if not state.feature_content_matches:
            _put_content(
                gh, config, path=DEMO_PATH, content=DEMO_TEXT,
                message="Add harmless disposable gateway demo change",
                branch=config.feature_branch,
            )
            reporter.emit("setup.demo_commit=created")
            continue
        if not state.protection_ready:
            gh.json(
                _repo_endpoint(config, "/branches/main/protection"),
                method="PUT",
                payload={
                    "required_status_checks": None,
                    "enforce_admins": True,
                    "required_pull_request_reviews": {
                        "dismiss_stale_reviews": False,
                        "require_code_owner_reviews": False,
                        "required_approving_review_count": 0,
                        "require_last_push_approval": False,
                    },
                    "restrictions": None,
                    "required_linear_history": False,
                    "allow_force_pushes": False,
                    "allow_deletions": False,
                    "block_creations": False,
                    "required_conversation_resolution": False,
                    "lock_branch": False,
                    "allow_fork_syncing": False,
                },
            )
            reporter.emit("setup.main_protection=configured")
            continue
        return state
    raise DemoSafetyError("repository setup did not converge after repeated verification")


def _operator_waiter(
    conn: sqlite3.Connection,
    db: DatabaseService,
    reporter: SafeReporter,
    *,
    expected_action: str,
    configured_action: str | None,
    input_fn: Callable[[str], str] = input,
) -> ApprovalWaiter:
    resolved = {"done": False}

    def resolve(_seconds: float) -> None:
        if resolved["done"]:
            return
        pending = db.list_pending_approvals()
        if len(pending) != 1:
            raise DemoSafetyError("expected exactly one pending demo approval")
        approval_id = pending[0]["escalation_id"]
        action = configured_action
        if action is None:
            phrase = f"{expected_action.upper()} {approval_id}"
            response = input_fn(f"Type {phrase} to resolve this demo approval: ")
            if response != phrase:
                raise DemoSafetyError("operator approval action was not explicitly confirmed")
            action = expected_action
        if action != expected_action:
            raise DemoSafetyError(
                f"this scenario requires operator action {expected_action!r}"
            )
        db.resolve_approval(
            approval_id=approval_id,
            outcome="approved" if action == "approve" else "rejected",
            reason=f"explicit real-demo operator action: {action}",
            reviewed_by="real-demo-operator",
        )
        reporter.emit(f"operator.approval_id={approval_id}")
        reporter.emit(f"operator.action={action}")
        resolved["done"] = True

    return ApprovalWaiter(conn, sleep=resolve)


def _gateway(
    conn: sqlite3.Connection,
    transport: RecordingTransport,
    *,
    waiter: ApprovalWaiter | None = None,
) -> GitHubGateway:
    return GitHubGateway(
        conn,
        GitHubCredential.from_config(),
        transport,
        config=GitHubGatewayConfig.from_config(),
        waiter=waiter,
        executor_id="github-real-demo",
        approval_timeout=300.0,
        approval_poll_interval=0.1,
    )


def _print_result(reporter: SafeReporter, label: str, result: Any) -> None:
    github_result = result.github_result
    if isinstance(github_result, dict):
        pr_number = github_result.get("number")
    else:
        pr_number = getattr(github_result, "number", None)
    reporter.emit(f"{label}.request_id={result.request_id}")
    reporter.emit(f"{label}.action_id={result.action_id}")
    reporter.emit(f"{label}.decision={result.decision}")
    reporter.emit(f"{label}.approval_id={result.approval_id}")
    reporter.emit(f"{label}.execution_id={result.execution_id}")
    status = result.execution_status.value if result.execution_status else None
    reporter.emit(f"{label}.execution_status={status}")
    reporter.emit(f"{label}.forwarded={result.forwarded}")
    reporter.emit(f"{label}.github_status_code={result.github_status_code}")
    reporter.emit(f"{label}.github_request_id={result.github_request_id}")
    if pr_number is not None:
        reporter.emit(f"{label}.pr_number={pr_number}")


def _pr_number_and_head(pr: Mapping[str, Any]) -> tuple[int, str]:
    number = pr.get("number")
    head_sha = pr.get("head", {}).get("sha")
    if not isinstance(number, int) or not isinstance(head_sha, str):
        raise DemoSafetyError("matching pull request lacks a valid number or head SHA")
    return number, head_sha


def _refresh_pr(gh: GhClient, config: DemoConfig, number: int) -> Mapping[str, Any]:
    pr = gh.json(_repo_endpoint(config, f"/pulls/{number}"))
    if not isinstance(pr, dict):
        raise DemoSafetyError("GitHub returned invalid pull-request verification data")
    return pr


def _load_rejection_evidence(
    conn: sqlite3.Connection, key: str
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT g.action_id, g.decision_id, g.approval_id, g.execution_id,
               d.decision, e.status AS approval_status
        FROM github_gateway_requests g
        JOIN decisions d ON d.decision_id = g.decision_id
        JOIN escalations e ON e.escalation_id = g.approval_id
        WHERE g.idempotency_key = ?
        """,
        (key,),
    ).fetchone()


def _assert_trusted_protected_base(conn: sqlite3.Connection, action_id: str) -> None:
    row = conn.execute(
        "SELECT payload_json FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    try:
        payload = json.loads(row["payload_json"]) if row is not None else {}
    except (TypeError, json.JSONDecodeError) as exc:
        raise DemoSafetyError("persisted GitHub action payload is invalid") from exc
    observed = payload.get("observed", {}) if isinstance(payload, dict) else {}
    if (
        observed.get("operation") != "merge_pull_request"
        or observed.get("protected_base") is not True
    ):
        raise DemoSafetyError("trusted observations did not identify protected main")


def _create_or_reuse_pr(
    gh: GhClient,
    config: DemoConfig,
    conn: sqlite3.Connection,
    transport: RecordingTransport,
    state: RemoteState,
    reporter: SafeReporter,
) -> Mapping[str, Any]:
    if state.pull_request is not None:
        reporter.emit("create_pr.recovered_remote=True")
        return state.pull_request
    if state.feature_sha is None:
        raise DemoSafetyError("feature branch is not ready")
    request = CreatePullRequest(
        owner=config.owner,
        repository=config.repository,
        title=PR_TITLE,
        head=config.feature_branch,
        base="main",
        body=PR_BODY,
    )
    key = deterministic_key(config, "create-pr", state.feature_sha)
    suffix = f"/repos/{config.owner}/{config.repository}/pulls"
    before = transport.count("POST", suffix)
    result = _gateway(conn, transport).execute(request, actor=AGENT, idempotency_key=key)
    if result.decision not in {"ALLOW", "WARN"} or not result.forwarded:
        raise DemoSafetyError("governed pull-request creation was not forwarded")
    _print_result(reporter, "create_pr", result)
    normalized = result.github_result
    number = getattr(normalized, "number", None)
    candidate = getattr(normalized, "html_url", None)
    if not isinstance(number, int):
        raise DemoSafetyError("gateway did not return a real pull-request number")
    reporter.emit(
        f"create_pr.url={canonical_pr_url(config.owner, config.repository, number, candidate)}"
    )
    replay = _gateway(conn, transport).execute(request, actor=AGENT, idempotency_key=key)
    if replay.to_dict() != result.to_dict() or transport.count("POST", suffix) != before + 1:
        raise DemoSafetyError("pull-request idempotent replay forwarded a duplicate mutation")
    try:
        _gateway(conn, transport).execute(
            CreatePullRequest(
                owner=config.owner,
                repository=config.repository,
                title=f"{PR_TITLE} altered",
                head=config.feature_branch,
                base="main",
                body=PR_BODY,
            ),
            actor=AGENT,
            idempotency_key=key,
        )
    except IdempotencyConflictError:
        reporter.emit("create_pr.same_key_different_request=conflict")
    else:
        raise DemoSafetyError("same-key/different-request did not conflict")
    reporter.emit("create_pr.idempotent_replay=no_duplicate")
    return _refresh_pr(gh, config, number)


def _run_rejected_merge(
    gh: GhClient,
    config: DemoConfig,
    conn: sqlite3.Connection,
    transport: RecordingTransport,
    pr: Mapping[str, Any],
    reporter: SafeReporter,
    *,
    configured_action: str | None,
    input_fn: Callable[[str], str] = input,
) -> None:
    number, head_sha = _pr_number_and_head(pr)
    key = deterministic_key(config, "merge-reject", f"{number}:{head_sha}")
    suffix = f"/repos/{config.owner}/{config.repository}/pulls/{number}/merge"
    existing = _load_rejection_evidence(conn, key)
    if existing is not None:
        if (
            existing["decision"] != "ESCALATE"
            or existing["approval_status"] != "rejected"
            or existing["execution_id"] is not None
        ):
            raise DemoSafetyError("stored rejected-merge evidence is inconsistent")
        reporter.emit("rejected_merge.recovered_local=True")
    else:
        db = DatabaseService(conn)
        waiter = _operator_waiter(
            conn, db, reporter, expected_action="reject",
            configured_action=configured_action, input_fn=input_fn,
        )
        before = transport.count("PUT", suffix)
        try:
            _gateway(conn, transport, waiter=waiter).execute(
                MergePullRequest(
                    owner=config.owner,
                    repository=config.repository,
                    pull_number=number,
                    merge_method="squash",
                    expected_head_sha=head_sha,
                ),
                actor=AGENT,
                idempotency_key=key,
            )
        except ExecutionRejectedError:
            pass
        else:
            raise DemoSafetyError("the rejected merge unexpectedly returned")
        if transport.count("PUT", suffix) != before:
            raise DemoSafetyError("the rejected merge reached GitHub's merge endpoint")
        existing = _load_rejection_evidence(conn, key)
        if existing is None:
            raise DemoSafetyError("rejected-merge evidence was not persisted")
    if existing["execution_id"] is not None:
        raise DemoSafetyError("a GitHub mutation execution started for the rejected merge")
    _assert_trusted_protected_base(conn, existing["action_id"])
    execution_count = conn.execute(
        "SELECT COUNT(*) FROM executions WHERE action_id = ?",
        (existing["action_id"],),
    ).fetchone()[0]
    if execution_count != 0:
        raise DemoSafetyError("an execution record exists for the rejected merge")
    verified = _refresh_pr(gh, config, number)
    if verified.get("state") != "open" or verified.get("merged") is True:
        raise DemoSafetyError("the rejected pull request is not open and unmerged")
    reporter.emit("rejected_merge.decision=ESCALATE")
    reporter.emit(f"rejected_merge.action_id={existing['action_id']}")
    reporter.emit(f"rejected_merge.decision_id={existing['decision_id']}")
    reporter.emit(f"rejected_merge.approval_id={existing['approval_id']}")
    reporter.emit("rejected_merge.approval=rejected")
    reporter.emit("rejected_merge.trusted_protected_base=True")
    reporter.emit("rejected_merge.forwarded=False")
    reporter.emit("rejected_merge.github_mutation_execution_started=False")
    reporter.emit("rejected_merge.merge_endpoint_calls=0")
    reporter.emit("rejected_merge.merged=False")


def _run_approved_merge(
    gh: GhClient,
    config: DemoConfig,
    conn: sqlite3.Connection,
    transport: RecordingTransport,
    pr: Mapping[str, Any],
    reporter: SafeReporter,
    *,
    configured_action: str | None,
    input_fn: Callable[[str], str] = input,
) -> None:
    number, head_sha = _pr_number_and_head(pr)
    rejection_key = deterministic_key(config, "merge-reject", f"{number}:{head_sha}")
    rejected = _load_rejection_evidence(conn, rejection_key)
    if rejected is None or rejected["approval_status"] != "rejected":
        raise DemoSafetyError("approved mode requires persisted prior rejection evidence")
    key = deterministic_key(config, "merge-approve", f"{number}:{head_sha}")
    suffix = f"/repos/{config.owner}/{config.repository}/pulls/{number}/merge"
    request = MergePullRequest(
        owner=config.owner,
        repository=config.repository,
        pull_number=number,
        merge_method="squash",
        expected_head_sha=head_sha,
    )
    before = transport.count("PUT", suffix)
    db = DatabaseService(conn)
    waiter = _operator_waiter(
        conn, db, reporter, expected_action="approve",
        configured_action=configured_action, input_fn=input_fn,
    )
    result = _gateway(conn, transport, waiter=waiter).execute(
        request, actor=AGENT, idempotency_key=key
    )
    if (
        result.decision != "ESCALATE"
        or not result.forwarded
        or getattr(result.github_result, "merged", None) is not True
    ):
        raise DemoSafetyError("approved protected merge did not succeed")
    _assert_trusted_protected_base(conn, result.action_id)
    if transport.count("PUT", suffix) != before + 1:
        raise DemoSafetyError("approved merge did not call the merge endpoint exactly once")
    _print_result(reporter, "approved_merge", result)
    reporter.emit("approved_merge.approval=approved")
    reporter.emit("approved_merge.trusted_protected_base=True")
    reporter.emit("approved_merge.merged=True")
    replay = _gateway(conn, transport).execute(request, actor=AGENT, idempotency_key=key)
    if replay.to_dict() != result.to_dict() or transport.count("PUT", suffix) != before + 1:
        raise DemoSafetyError("merge idempotent replay forwarded a duplicate mutation")
    reporter.emit("approved_merge.idempotent_replay=no_duplicate")
    verified = _refresh_pr(gh, config, number)
    if verified.get("merged") is not True or not verified.get("merged_at"):
        raise DemoSafetyError("GitHub did not verify the pull request as merged")
    reporter.emit("approved_merge.github_verified=True")


def database_contains_secret(conn: sqlite3.Connection, secret: str) -> bool:
    """Scan every application table value without serializing or printing the secret."""
    if not secret:
        return False
    tables = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    for table in tables:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
            raise DemoSafetyError("database contains an unsafe table identifier")
        for row in conn.execute(f'SELECT * FROM "{table}"').fetchall():
            for value in row:
                if isinstance(value, str) and secret in value:
                    return True
                if isinstance(value, bytes) and secret.encode("utf-8") in value:
                    return True
    return False


def _verify_local_evidence(
    conn: sqlite3.Connection, reporter: SafeReporter, token: str, *,
    require_approved: bool,
) -> None:
    verification = verify_audit_chain(conn)
    if not verification.valid:
        raise DemoSafetyError("the Voscus audit hash chain is invalid")
    if database_contains_secret(conn, token):
        raise DemoSafetyError("the GitHub token was found in persisted database data")
    if any(token in line for line in reporter.lines):
        raise DemoSafetyError("the GitHub token was found in console output")
    event_types = {
        row[0] for row in conn.execute("SELECT event_type FROM audit_log").fetchall()
    }
    required = {
        "github_gateway_evaluated",
        "github_gateway_authorization_required",
        "escalation_resolved",
    }
    if require_approved:
        required.update(
            {
                "github_gateway_execution_started",
                "github_gateway_forwarded",
                "github_gateway_succeeded",
            }
        )
    if not required.issubset(event_types):
        raise DemoSafetyError("required GitHub gateway audit events are missing")
    reporter.emit(f"audit_chain.valid={verification.valid}")
    reporter.emit(f"audit_chain.checked_events={verification.checked_count}")
    reporter.emit("token.console=absent")
    reporter.emit("token.logs=absent")
    reporter.emit("token.database_and_audit=absent")


def _database_path(config: DemoConfig) -> Path:
    safe_owner = re.sub(r"[^A-Za-z0-9_.-]", "_", config.owner)
    return _REPO_ROOT / "data" / f"github_gateway_real_demo_{safe_owner}.db"


def main(
    argv: Iterable[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    input_fn: Callable[[str], str] = input,
    gh: GhClient | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--setup-only", action="store_true",
        help="verify/converge disposable repository setup without running governed actions",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        config = DemoConfig.from_environment(environ)
        reporter = SafeReporter(config.token)
        gh_client = gh or GhClient()
        login = gh_client.authenticated_login()
        if config.owner.casefold() != login.casefold():
            # Organization ownership is allowed, but repository creation/admin rights
            # are still verified by each gh operation.
            reporter.emit("setup.owner_is_authenticated_organization_or_delegate=True")
        state = ensure_repository_setup(
            gh_client, config, reporter, input_fn=input_fn
        )
        reporter.emit(f"setup.repository={config.full_name}")
        reporter.emit("setup.visibility=public")
        reporter.emit(f"setup.reused={state.pull_request is not None}")
        if args.setup_only:
            reporter.emit("setup.status=ready")
            return 0

        db_path = _database_path(config)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = connect_db(str(db_path))
        initialize_db(conn)
        raw_transport = HttpxTransport(
            timeout_seconds=GitHubGatewayConfig.from_config().timeout_seconds,
            max_response_bytes=GitHubGatewayConfig.from_config().max_response_bytes,
        )
        transport = RecordingTransport(raw_transport)
        try:
            if state.merged:
                audit_count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                reporter.emit("demo.status=already_completed_remote")
                if audit_count:
                    _verify_local_evidence(
                        conn, reporter, config.token, require_approved=True
                    )
                else:
                    reporter.emit("audit_chain.status=unavailable_after_local_database_loss")
                    reporter.emit("demo.success_claimed=False")
                return 0
            if config.operator_action == "approve" and state.pull_request is None:
                raise DemoSafetyError(
                    "approve mode requires an existing matching pull request"
                )
            pr = _create_or_reuse_pr(
                gh_client, config, conn, transport, state, reporter
            )
            action = config.operator_action
            if action in {None, "reject"}:
                _run_rejected_merge(
                    gh_client, config, conn, transport, pr, reporter,
                    configured_action=action, input_fn=input_fn,
                )
            if action == "reject":
                _verify_local_evidence(
                    conn, reporter, config.token, require_approved=False
                )
                reporter.emit("demo.status=rejection_recorded")
                return 0
            refreshed = _refresh_pr(gh_client, config, _pr_number_and_head(pr)[0])
            _run_approved_merge(
                gh_client, config, conn, transport, refreshed, reporter,
                configured_action=action, input_fn=input_fn,
            )
            _verify_local_evidence(
                conn, reporter, config.token, require_approved=True
            )
            reporter.emit("demo.status=completed")
            return 0
        finally:
            transport.close()
            if transport.close_count != 1:
                raise DemoSafetyError("transport did not close exactly once")
            reporter.emit("transport.close_count=1")
            conn.close()
    except DemoSafetyError as exc:
        # Error messages are authored here and never include command output or secrets.
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
