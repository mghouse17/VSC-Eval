#!/usr/bin/env python
"""Real-network proof that trusted PR credential evidence blocks a GitHub merge.

This demo is read-only apart from the governed merge request, which the shipped
policy must BLOCK before forwarding. The operator pre-creates a disposable public
repository and one open same-repository PR changing only
``examples/demo-config.txt``. The file must contain AWS's documented nonfunctional
example access-key value. Neither that value nor repository content is printed.

Run:  python examples/github_pr_security_real_demo.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Mapping

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

# Reuse the existing real-demo safety and transport adapters; no setup mutation is used.
# pylint: disable=wrong-import-position
from github_gateway_real_demo import (  # noqa: E402
    DemoSafetyError,
    GhClient,
    RecordingTransport,
    SafeReporter,
    database_contains_secret,
)
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.store import connect_db, initialize_db  # noqa: E402
from voscus.engine.orchestrator import evaluate_action  # noqa: E402
from voscus.engine.provenance import CONNECTOR_OBSERVED  # noqa: E402
from voscus.github_gateway import (  # noqa: E402
    GitHubCredential,
    GitHubGateway,
    GitHubGatewayConfig,
    MergePullRequest,
)
from voscus.github_gateway.client import GitHubClient  # noqa: E402
from voscus.github_gateway.preflight import assess  # noqa: E402
from voscus.policy_provider import PolicyProvider  # noqa: E402
from voscus.transport import HttpxTransport  # noqa: E402
# pylint: enable=wrong-import-position

DEFAULT_REPOSITORY = "voscus-github-pr-security-demo"
DESCRIPTION = "Disposable public repository for the Voscus PR credential-block demo."
TOPIC = "voscus-github-pr-security-demo"
DEMO_PATH = "examples/demo-config.txt"
MATCHED_RULE = "github-block-secret-in-content"
_NONFUNCTIONAL_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
AGENT = ActorIdentity(actor_type="agent", actor_id="real-pr-security-demo-agent")


@dataclass(frozen=True)
class SecurityDemoConfig:
    """Validated environment configuration for one pre-created disposable PR."""

    owner: str
    repository: str
    pull_number: int
    token: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repository}"

    @classmethod
    def from_environment(
        cls, environ: Mapping[str, str] | None = None,
    ) -> "SecurityDemoConfig":
        values = os.environ if environ is None else environ
        owner = values.get("VOSCUS_SECURITY_DEMO_GITHUB_OWNER", "").strip()
        repository = values.get(
            "VOSCUS_SECURITY_DEMO_GITHUB_REPOSITORY", DEFAULT_REPOSITORY
        ).strip()
        raw_pull = values.get("VOSCUS_SECURITY_DEMO_GITHUB_PULL_NUMBER", "").strip()
        token = values.get("VOSCUS_GITHUB_TOKEN", "")
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", owner):
            raise DemoSafetyError("VOSCUS_SECURITY_DEMO_GITHUB_OWNER is required or malformed")
        if repository != DEFAULT_REPOSITORY:
            raise DemoSafetyError(
                f"VOSCUS_SECURITY_DEMO_GITHUB_REPOSITORY must be {DEFAULT_REPOSITORY!r}"
            )
        try:
            pull_number = int(raw_pull)
        except ValueError as exc:
            raise DemoSafetyError(
                "VOSCUS_SECURITY_DEMO_GITHUB_PULL_NUMBER must be a positive integer"
            ) from exc
        if pull_number < 1:
            raise DemoSafetyError(
                "VOSCUS_SECURITY_DEMO_GITHUB_PULL_NUMBER must be a positive integer"
            )
        if not token.strip():
            raise DemoSafetyError("VOSCUS_GITHUB_TOKEN is required")
        allowed = {
            item.strip() for item in
            values.get("VOSCUS_GITHUB_ALLOWED_REPOSITORIES", "").split(",")
            if item.strip()
        }
        full_name = f"{owner}/{repository}"
        if full_name not in allowed:
            raise DemoSafetyError(
                "VOSCUS_GITHUB_ALLOWED_REPOSITORIES must contain the exact demo repository"
            )
        protected = {
            item.strip() for item in
            values.get("VOSCUS_GITHUB_PROTECTED_BRANCHES", "main,master").split(",")
            if item.strip()
        }
        if "main" not in protected:
            raise DemoSafetyError("main must be listed in VOSCUS_GITHUB_PROTECTED_BRANCHES")
        return cls(owner, repository, pull_number, token)


def _endpoint(config: SecurityDemoConfig, suffix: str = "") -> str:
    return f"repos/{config.owner}/{config.repository}{suffix}"


def _inspect_disposable_pr(gh: GhClient, config: SecurityDemoConfig) -> Mapping[str, object]:
    repository = gh.json(_endpoint(config))
    if (  # pylint: disable=too-many-boolean-expressions
        not isinstance(repository, dict)
        or repository.get("name") != DEFAULT_REPOSITORY
        or repository.get("private") is not False
        or repository.get("visibility") != "public"
        or repository.get("description") != DESCRIPTION
        or repository.get("default_branch") != "main"
    ):
        raise DemoSafetyError("the repository does not match the disposable security demo")
    topics = gh.json(_endpoint(config, "/topics"))
    if not isinstance(topics, dict) or topics.get("names") != [TOPIC]:
        raise DemoSafetyError("the repository does not have the exact disposable demo topic")
    pr = gh.json(_endpoint(config, f"/pulls/{config.pull_number}"))
    if not isinstance(pr, dict):
        raise DemoSafetyError("GitHub returned invalid pull-request state")
    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    base = pr.get("base") if isinstance(pr.get("base"), dict) else {}
    head_repo = head.get("repo") if isinstance(head.get("repo"), dict) else {}
    if (
        pr.get("state") != "open" or pr.get("merged") is True
        or head_repo.get("full_name") != config.full_name
        or base.get("ref") != "main"
        or not isinstance(head.get("sha"), str)
    ):
        raise DemoSafetyError("the configured PR is not an open same-repository PR to main")
    files = gh.json(_endpoint(config, f"/pulls/{config.pull_number}/files?per_page=100"))
    if (
        not isinstance(files, list) or len(files) != 1
        or not isinstance(files[0], dict)
        or files[0].get("filename") != DEMO_PATH
        or files[0].get("status") not in {"added", "modified"}
    ):
        raise DemoSafetyError(
            f"the disposable PR must change exactly {DEMO_PATH!r}"
        )
    return pr


def _confirm(config: SecurityDemoConfig, input_fn: Callable[[str], str]) -> None:
    phrase = f"INSPECT AND BLOCK {config.full_name}#{config.pull_number}"
    entered = input_fn(f"Type {phrase} to run the governed block proof: ").strip()
    if entered != phrase:
        raise DemoSafetyError("exact disposable PR confirmation was not provided")


def _database_path(config: SecurityDemoConfig) -> Path:
    owner = re.sub(r"[^A-Za-z0-9_.-]", "_", config.owner)
    return _REPO_ROOT / "data" / f"github_pr_security_demo_{owner}_{config.pull_number}.db"


def _safe_evidence(conn: sqlite3.Connection, action_id: str, decision_id: str) -> tuple[str, int]:
    action_row = conn.execute(
        "SELECT payload_json FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    decision_row = conn.execute(
        "SELECT triggered_rules_json FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    audit_row = conn.execute(
        "SELECT metadata_json FROM audit_log "
        "WHERE event_type = 'github_gateway_evaluated' AND action_id = ? "
        "ORDER BY rowid DESC LIMIT 1",
        (action_id,),
    ).fetchone()
    try:
        payload = json.loads(action_row[0])
        rules = json.loads(decision_row[0])
        metadata = json.loads(audit_row[0])
    except (TypeError, json.JSONDecodeError) as exc:
        raise DemoSafetyError("persisted security evidence is invalid") from exc
    observed = payload.get("observed", {})
    observer = metadata.get("observer", {})
    if (
        observed.get("secret_detected") is not True
        or observer.get("facts_source") != CONNECTOR_OBSERVED
        or "aws_access_key" not in observer.get("secret_types", [])
        or MATCHED_RULE not in rules
    ):
        raise DemoSafetyError("trusted credential-block evidence is missing")
    files_changed = observer.get("files_changed")
    if not isinstance(files_changed, int):
        raise DemoSafetyError("trusted changed-file count is missing")
    return MATCHED_RULE, files_changed


def main(  # pylint: disable=too-many-locals,too-many-statements
    argv: Iterable[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    input_fn: Callable[[str], str] = input,
    gh: GhClient | None = None,
) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(
        list(argv) if argv is not None else None
    )
    try:
        config = SecurityDemoConfig.from_environment(environ)
        reporter = SafeReporter(config.token)
        gh_client = gh or GhClient()
        gh_client.authenticated_login()
        pr = _inspect_disposable_pr(gh_client, config)
        _confirm(config, input_fn)
        head_sha = pr["head"]["sha"]  # type: ignore[index]
        request = MergePullRequest(
            owner=config.owner,
            repository=config.repository,
            pull_number=config.pull_number,
            merge_method="squash",
            expected_head_sha=head_sha,
        )
        db_path = _database_path(config)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = connect_db(str(db_path))
        initialize_db(conn)
        gateway_config = GitHubGatewayConfig.from_config()
        credential = GitHubCredential.from_config()
        raw_transport = HttpxTransport(
            timeout_seconds=gateway_config.timeout_seconds,
            max_response_bytes=gateway_config.max_response_bytes,
        )
        transport = RecordingTransport(raw_transport)
        provider = PolicyProvider.from_file(gateway_config.policy_path)
        try:
            # Safety precheck: a broken/missing BLOCK policy must never turn this
            # demonstration into an accidental merge.
            preview_client = GitHubClient(credential, transport, gateway_config)
            preview = assess(request, AGENT.actor_id, gateway_config, preview_client)
            preview_result = evaluate_action(
                action=preview.action,
                policy_set=provider.get(),
                observation=preview.connector_observation,
                facts_source=CONNECTOR_OBSERVED,
            )
            if preview_result.decision_result.decision.value != "BLOCK":
                raise DemoSafetyError("trusted preview did not return BLOCK; merge not attempted")
            key = hashlib.sha256(
                f"{config.full_name}:{config.pull_number}:{head_sha}:credential-block".encode()
            ).hexdigest()
            result = GitHubGateway(
                conn, credential, transport, config=gateway_config,
                policy_provider=provider, executor_id="github-pr-security-real-demo",
            ).execute(request, actor=AGENT, idempotency_key=key, wait_for_approval=False)
            if result.decision != "BLOCK" or result.forwarded:
                raise DemoSafetyError("the governed merge was not blocked")
            if transport.count(
                "PUT", f"/repos/{config.owner}/{config.repository}/pulls/"
                f"{config.pull_number}/merge"
            ):
                raise DemoSafetyError("the blocked merge reached GitHub's merge endpoint")
            refreshed = gh_client.json(_endpoint(config, f"/pulls/{config.pull_number}"))
            if (
                not isinstance(refreshed, dict)
                or refreshed.get("state") != "open"
                or refreshed.get("merged") is True
            ):
                raise DemoSafetyError("the pull request did not remain open and unmerged")
            matched_rule, files_changed = _safe_evidence(
                conn, result.action_id, result.decision_id
            )
            verification = verify_audit_chain(conn)
            if not verification.valid:
                raise DemoSafetyError("the audit chain is invalid")
            if database_contains_secret(conn, config.token):
                raise DemoSafetyError("the GitHub token was found in persisted data")
            if database_contains_secret(conn, _NONFUNCTIONAL_EXAMPLE):
                raise DemoSafetyError("the example credential was found in persisted data")
            if any(_NONFUNCTIONAL_EXAMPLE in line for line in reporter.lines):
                raise DemoSafetyError("the example credential was found in console output")
            reporter.emit(f"Observed PR head: {head_sha[:12]}")
            reporter.emit(f"Changed files: {files_changed}")
            reporter.emit("Trusted credential signal: detected (aws_access_key)")
            reporter.emit(f"Facts source: {CONNECTOR_OBSERVED}")
            reporter.emit("Decision: BLOCK")
            reporter.emit(f"Matched rule: {matched_rule}")
            reporter.emit("Merge forwarded: false")
            reporter.emit("PR state after decision: open; merged=false")
            reporter.emit(f"Audit chain: valid ({verification.checked_count} events)")
            reporter.emit("Credential values persisted: false")
            return 0
        finally:
            transport.close()
            if transport.close_count != 1:
                raise DemoSafetyError("transport did not close exactly once")
            conn.close()
    except DemoSafetyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
