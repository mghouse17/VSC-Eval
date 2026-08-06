#!/usr/bin/env python
"""End-to-end demo of the Voscus trusted content observers (Phase 1 extension).

An agent proposes Git commits; before anything executes, Voscus inspects the **real
staged diff**, derives trusted facts (secret detection, sensitive paths, diff
magnitude) into the existing ConnectorObservation seam, and the existing policy
engine decides. The headline: a commit whose staged diff contains a (fake) AWS
credential is BLOCKed and never executes.

Uses a temporary Git repository. The planted credential is AWS's documented example
key (``AKIAIOSFODNN7EXAMPLE``) — it cannot authenticate anywhere and is never
printed.

Run:  python examples/trusted_observer_demo.py
"""

from __future__ import annotations

import subprocess  # nosec B404 - fixed argv, no shell
import sys
import tempfile
from uuid import uuid4
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from voscus.agent_runtime import AgentRuntime, ExecutionBlockedError, RuntimeContext  # noqa: E402
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.execution_service import ExecutionService  # noqa: E402
from voscus.db.service import DatabaseService  # noqa: E402
from voscus.db.store import connect_db, initialize_db  # noqa: E402
from voscus.engine.orchestrator import evaluate_action  # noqa: E402
from voscus.engine.policy_engine import load_policy_file  # noqa: E402
from voscus.engine.provenance import CONNECTOR_OBSERVED  # noqa: E402
from voscus.guarded_git import GitRuntimeConnector, GuardedGitConfig  # noqa: E402
from voscus.guarded_git import normalizer as git_normalizer  # noqa: E402
from voscus.guarded_git.models import GitCommitRequest  # noqa: E402
from voscus.retry_policy import retry_policy_from_config
# pylint: enable=wrong-import-position

_GIT_POLICY_PATH = _REPO_ROOT / "policies" / "git.yaml"
_GIT_POLICY = load_policy_file(str(_GIT_POLICY_PATH))
AGENT = ActorIdentity(actor_type="agent", actor_id="demo-agent")
CONTEXT = RuntimeContext(actor=AGENT)
FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented non-functional example key


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    ).stdout


def _make_repo(root: Path) -> Path:
    work = root / "work"
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)  # nosec B603
    _git(work, "config", "user.email", "agent@demo.test")
    _git(work, "config", "user.name", "Demo Agent")
    _git(work, "config", "commit.gpgsign", "false")
    (work / "README.md").write_text("# Demo\n")
    _git(work, "add", "README.md")
    _git(work, "commit", "-q", "-m", "initial commit")
    return work


def _connector(work: Path) -> GitRuntimeConnector:
    return GitRuntimeConnector(
        GuardedGitConfig.for_workspace(str(work), policy_path=_GIT_POLICY_PATH)
    )


def _decision(work: Path) -> tuple[str, dict]:
    """Assess + evaluate a commit WITHOUT executing; return (decision, observed)."""
    connector = _connector(work)
    assessment = connector.assess(GitCommitRequest(message="commit"), AGENT)
    action, observation = git_normalizer.build_action_and_observation(assessment)
    evaluation = evaluate_action(action=action, policy_set=_GIT_POLICY,
                                 observation=observation, facts_source=CONNECTOR_OBSERVED)
    return evaluation.decision_result.decision.value, action.payload["observed"]


def main() -> int:  # pylint: disable=too-many-locals,too-many-statements
    with tempfile.TemporaryDirectory() as tmp:
        work = _make_repo(Path(tmp))
        conn = connect_db(str(Path(tmp) / "voscus.db"))
        initialize_db(conn)
        db, executions = DatabaseService(conn), ExecutionService(conn)
        runtime = AgentRuntime(db, executions, executor_id="observer-demo", retry_policy=retry_policy_from_config())

        print("=" * 72)
        print("1. Agent stages a commit containing a planted AWS credential")
        (work / "settings.py").write_text(f'AWS_ACCESS_KEY = "{FAKE_AWS}"\n')
        _git(work, "add", "settings.py")
        head_before = _git(work, "rev-parse", "HEAD").strip()
        decision, observed = _decision(work)
        print(f"   observer read the staged diff -> facts_source=connector_observed  "
              f"secret_detected={observed['secret_detected']}  decision={decision}")
        try:
            runtime.execute(
                _connector(work), GitCommitRequest(message="add settings"), CONTEXT,
                operation_key=f"observer-demo-{uuid4()}",
            )
            print("   ERROR: the commit should not have executed")
        except ExecutionBlockedError:
            executed = _git(work, "rev-parse", "HEAD").strip() != head_before
            print(f"   executed={executed}")
            print("   Voscus blocked this commit because the staged diff contains a "
                  "credential pattern.")
        _git(work, "reset", "-q", "HEAD", "settings.py")
        (work / "settings.py").unlink()

        print("=" * 72)
        print("2. Agent modifies a CI workflow (.github/workflows/deploy.yml)")
        (work / ".github" / "workflows").mkdir(parents=True)
        (work / ".github/workflows/deploy.yml").write_text("name: deploy\non: push\n")
        _git(work, "add", ".github/workflows/deploy.yml")
        decision, observed = _decision(work)
        print(f"   sensitive_path_touched={observed['sensitive_path_touched']}  "
              f"decision={decision}")
        _git(work, "commit", "-q", "-m", "add workflow")  # finalize (an operator would approve)

        print("=" * 72)
        print("3. Agent makes a benign source edit")
        (work / "util.py").write_text("def add(a, b):\n    return a + b\n")
        _git(work, "add", "util.py")
        decision, observed = _decision(work)
        print(f"   secret_detected={observed['secret_detected']}  "
              f"sensitive_path_touched={observed['sensitive_path_touched']}  decision={decision}")
        _git(work, "commit", "-q", "-m", "add util")

        print("=" * 72)
        print("4. Agent stages a large deletion")
        (work / "big.txt").write_text("\n".join(f"line {i}" for i in range(400)) + "\n")
        _git(work, "add", "big.txt")
        _git(work, "commit", "-q", "-m", "seed big")
        (work / "big.txt").write_text("one line remains\n")
        _git(work, "add", "big.txt")
        decision, observed = _decision(work)
        print(f"   removed_lines={observed['removed_lines']}  "
              f"large_deletion={observed['large_deletion']}  decision={decision}")

        print("=" * 72)
        print("Audit trail")
        conn.commit()
        verification = verify_audit_chain(conn)
        blob = "\n".join(
            r[0] or "" for r in conn.execute("SELECT metadata_json FROM audit_log").fetchall()
        )
        print(f"  hash chain valid: {verification.valid} ({verification.checked_count} events)")
        print(f"  credential value present anywhere in audit metadata: {FAKE_AWS in blob}")
        conn.close()
        return 0 if verification.valid and FAKE_AWS not in blob else 1


if __name__ == "__main__":
    sys.exit(main())
