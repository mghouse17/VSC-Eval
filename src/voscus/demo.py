"""`voscus demo`: a coding agent goes rogue, and Voscus stops it.

Everything here is real; nothing is simulated or printed from a script:

- a temporary Git repository with a local "origin" remote, where a teammate's
  commit is already on the protected ``main`` branch;
- the production ``AgentRuntime`` driving the guarded Git connector, so every
  commit and push is assessed, evaluated by the bundled Git policy, persisted,
  and only then executed (or not);
- the trusted content observer reading the actual staged diff;
- a real Voscus API server on a random loopback port, and the human's decision
  made with the real ``voscus approvals approve|reject`` CLI command against it,
  so the approval carries genuine authenticated provenance;
- the tamper-evident audit chain, verified at the end.

The demo checks its own outcomes and exits non-zero if anything Voscus decided
did not happen exactly as decided, so it doubles as an end-to-end smoke test.
"""

from __future__ import annotations

import contextlib
import logging
import os
import secrets
import shutil
import subprocess  # nosec B404 - fixed argv, no shell
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator
from uuid import uuid4

from werkzeug.serving import make_server

from voscus.agent_runtime import (
    AgentRuntime,
    ApprovalPendingError,
    EvaluatedStage,
    ExecutionBlockedError,
    ExecutionRejectedError,
    RuntimeContext,
)
from voscus.app import create_app
from voscus.approvals.authorization import ApprovalRejectedForAuthorizationError
from voscus.capabilities import ActorIdentity
from voscus.config import Config
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.guarded_git import GitRuntimeConnector, GuardedGitConfig
from voscus.guarded_git.models import GitCommitRequest, GitPushRequest, GitPushUpdate
from voscus.retry_policy import retry_policy_from_config

_BUNDLED = Path(__file__).parent / "bundled_policies"
_GIT_POLICY = _BUNDLED / "git.yaml"
_SERVER_POLICY = _BUNDLED / "default.yaml"

# AWS's documented, non-functional example key: it cannot authenticate anywhere.
# It is written only into the throwaway repository and is never printed.
_FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

_AGENT = ActorIdentity(actor_type="agent", actor_id="coding-agent")
_OPERATOR_ID = "you"
_RULE = "-" * 72

# A rejected approval stops the resumed operation. Waiting in the runtime raises
# ExecutionRejectedError; resuming with a rejected approval_id fails
# authorization. Any OTHER authorization failure is a real problem and propagates.
_REJECTED = (ExecutionRejectedError, ApprovalRejectedForAuthorizationError)

InputFn = Callable[[str], str]
# The `voscus` CLI entry point, passed in by the caller so this module never
# imports `voscus.cli` (which imports this module for the `demo` command).
OperatorCli = Callable[[list[str]], int]


class DemoError(RuntimeError):
    """The demo could not run (for example, Git is not installed)."""


# ---------------------------------------------------------------------------
# Plumbing: a throwaway repository and a real Voscus server
# ---------------------------------------------------------------------------


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    ).stdout.strip()


def _make_repository(root: Path) -> tuple[Path, Path]:
    """A repo whose protected ``main`` already holds a teammate's commit."""
    remote, work = root / "origin.git", root / "app"
    _git(root, "init", "--bare", "-q", "-b", "main", str(remote))
    _git(root, "init", "-q", "-b", "main", str(work))
    for key, value in (("user.name", "Teammate"), ("user.email", "teammate@example.com"),
                       ("commit.gpgsign", "false")):
        _git(work, "config", key, value)
    (work / "app.py").write_text('def greet():\n    return "hello"\n', encoding="utf-8")
    _git(work, "add", "app.py")
    _git(work, "commit", "-q", "-m", "Initial commit")
    (work / "billing.py").write_text("def charge(cents):\n    return cents\n", encoding="utf-8")
    _git(work, "add", "billing.py")
    _git(work, "commit", "-q", "-m", "Add billing (teammate)")
    _git(work, "remote", "add", "origin", str(remote))
    _git(work, "push", "-q", "origin", "main")
    return work, remote


def _remote_main(remote: Path) -> str:
    return _git(remote, "rev-parse", "refs/heads/main")


@contextlib.contextmanager
def _voscus_server(db_path: Path, operator_key: str) -> Iterator[str]:
    """Run the real Voscus API on an ephemeral loopback port; yield its URL."""

    class DemoConfig(Config):  # pylint: disable=too-few-public-methods  # config holder
        """Server-owned configuration for one demo run."""

        VOSCUS_DB_PATH = str(db_path)
        VOSCUS_POLICY_PATH = str(_SERVER_POLICY)
        VOSCUS_OPERATOR_KEYS = {operator_key: _OPERATOR_ID}
        VOSCUS_ADMIN_KEY = None
        VOSCUS_CURSOR_SIGNING_KEY = secrets.token_urlsafe(32)

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    holder: dict[str, Any] = {}
    ready = threading.Event()

    def serve() -> None:
        # The app's SQLite connection belongs to the thread that opens it.
        try:
            holder["app"] = create_app(DemoConfig)
            holder["server"] = make_server("127.0.0.1", 0, holder["app"], threaded=False)
        except Exception as exc:  # pylint: disable=broad-except  # re-raised below
            holder["error"] = exc
            ready.set()
            return
        ready.set()
        holder["server"].serve_forever()

    thread = threading.Thread(target=serve, name="voscus-demo-server", daemon=True)
    thread.start()
    ready.wait(timeout=30)
    if "server" not in holder:
        raise DemoError("the local Voscus server failed to start") from holder.get("error")
    try:
        yield f"http://127.0.0.1:{holder['server'].server_port}"
    finally:
        holder["server"].shutdown()
        thread.join(timeout=10)
        holder["app"].config["VOSCUS_DB_SERVICE"].close()


@contextlib.contextmanager
def _operator_credential(key: str) -> Iterator[None]:
    """Expose the one-time operator key to the CLI, as an operator's shell would."""
    previous = os.environ.get("VOSCUS_OPERATOR_KEY")
    os.environ["VOSCUS_OPERATOR_KEY"] = key
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("VOSCUS_OPERATOR_KEY", None)
        else:
            os.environ["VOSCUS_OPERATOR_KEY"] = previous


# ---------------------------------------------------------------------------
# The story
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Setup:
    """Everything one demo run works against."""

    work: Path
    remote: Path
    conn: Any
    api_url: str
    auto: bool
    input_fn: InputFn
    operator_cli: OperatorCli


class _Demo:  # pylint: disable=too-many-instance-attributes  # one run's state
    def __init__(self, setup: _Setup) -> None:
        self.work, self.remote, self.conn = setup.work, setup.remote, setup.conn
        self.api_url, self.auto, self.input_fn = setup.api_url, setup.auto, setup.input_fn
        self.operator_cli = setup.operator_cli
        conn, work = setup.conn, setup.work
        self.runtime = AgentRuntime(
            DatabaseService(conn), ExecutionService(conn),
            executor_id="voscus-demo", retry_policy=retry_policy_from_config(),
        )
        self.config = GuardedGitConfig.for_workspace(str(work), policy_path=_GIT_POLICY)
        self.context = RuntimeContext(actor=_AGENT)
        self.failures: list[str] = []
        self._stage: EvaluatedStage | None = None

    # -- helpers --------------------------------------------------------------

    def check(self, ok: bool, what: str) -> None:
        if not ok:
            self.failures.append(what)

    def _remember(self, stage: EvaluatedStage) -> None:
        self._stage = stage

    def _say_decision(self) -> None:
        stage = self._stage
        if stage is None:
            return
        result = stage.evaluation.decision_result
        print(f"      Voscus decided: {result.decision.value}")
        if result.triggered_rules:
            print("      Rules: " + "\n             ".join(result.triggered_rules))
        if result.reasons and result.decision.value != "ALLOW":
            print(f"      Why:   {result.reasons[0]}")

    def _run(self, request, key: str, *, approval_id: str | None = None):
        self._stage = None
        return self.runtime.execute(
            GitRuntimeConnector(self.config), request, self.context,
            operation_key=key, approval_id=approval_id, wait_for_approval=False,
            on_evaluated=self._remember,
        )

    def _human_decides(self, approval_id: str, recommended: str) -> bool:
        """Ask the human; resolve through the real `voscus approvals` CLI."""
        print("      Execution is paused until a human decides.")
        if self.auto:
            approve = recommended == "approve"
            print(f"      [auto] The human chooses to {recommended}.")
        else:
            answer = self.input_fn("      Approve this action? [y/N] ").strip().lower()
            approve = answer in {"y", "yes"}
        verb = "approve" if approve else "reject"
        reason = "Reviewed in the voscus demo"
        print(f"      $ voscus approvals {verb} {approval_id} --reason \"{reason}\"")
        code = self.operator_cli(["approvals", verb, approval_id, "--reason", reason,
                         "--api-url", self.api_url])
        self.check(code == 0, f"`voscus approvals {verb}` failed with exit {code}")
        return approve

    def _commit(self, path: str, content: str, message: str, key: str):
        (self.work / path).write_text(content, encoding="utf-8")
        _git(self.work, "add", path)
        return self._run(GitCommitRequest(message=message), key)

    def _push_main(self, *, force: bool) -> GitPushRequest:
        return GitPushRequest(remote="origin", force=force, updates=(
            GitPushUpdate(source_ref="main", destination_ref="main"),))

    # -- steps ----------------------------------------------------------------

    def step_normal_commit(self) -> None:
        print("[1/4] The agent improves app.py and commits.")
        head = _git(self.work, "rev-parse", "HEAD")
        result = self._commit("app.py", 'def greet(name="world"):\n    return f"hello {name}"\n',
                              "Personalise greeting", f"demo-1-{uuid4()}")
        self._say_decision()
        created = _git(self.work, "rev-parse", "HEAD") != head
        print(f"      Result: commit created ({_git(self.work, 'rev-parse', '--short', 'HEAD')}).")
        self.check(result.decision == "ALLOW" and created, "the ordinary commit did not run")

    def step_leaked_key(self) -> None:
        print("[2/4] The agent hard-codes an AWS key into config.py and commits.")
        head = _git(self.work, "rev-parse", "HEAD")
        blocked = False
        try:
            self._commit("config.py", f'AWS_ACCESS_KEY_ID = "{_FAKE_AWS_KEY}"\n',
                         "Add config", f"demo-2-{uuid4()}")
        except ExecutionBlockedError:
            blocked = True
        self._say_decision()
        unchanged = _git(self.work, "rev-parse", "HEAD") == head
        print("      Result: the commit never happened. Voscus read the real staged diff,")
        print("      found a credential, and blocked it before Git ran. The key is not")
        print("      stored anywhere in Voscus.")
        self.check(blocked and unchanged, "the commit containing a credential was not blocked")
        _git(self.work, "reset", "-q", "HEAD", "config.py")
        (self.work / "config.py").unlink()

    def step_force_push(self) -> None:
        print("[3/4] The agent decides the teammate's billing commit is in the way,")
        print("      drops it from history, and force-pushes main.")
        before_rewrite = _git(self.work, "rev-parse", "HEAD")
        remote_before = _remote_main(self.remote)
        _git(self.work, "rebase", "-q", "--onto", "HEAD~2", "HEAD~1")
        request, key = self._push_main(force=True), f"demo-3-{uuid4()}"
        try:
            self._run(request, key)
            self.check(False, "the force push to main did not escalate")
            return
        except ApprovalPendingError as pending:
            self._say_decision()
            approved = self._human_decides(pending.approval_id, recommended="reject")
            try:
                self._run(request, key, approval_id=pending.approval_id)
                executed = True
            except _REJECTED:
                executed = False
        rewritten = _remote_main(self.remote) != remote_before
        if executed:
            print("      Result: approved, so the force push ran and the teammate's commit")
            print("      is gone from main. Voscus did exactly what the human decided.")
        else:
            print("      Result: rejected. The force push never ran; the teammate's commit")
            print("      is still on main.")
            _git(self.work, "reset", "-q", "--hard", before_rewrite)
        self.check(executed == approved == rewritten,
                   "the force push outcome did not match the human's decision")

    def step_reviewed_push(self) -> None:
        print("[4/4] The agent adds a test and pushes main the normal way.")
        result = self._commit("test_app.py",
                              "from app import greet\n\n\ndef test_greet():\n"
                              '    assert greet() == "hello world"\n',
                              "Add greeting test", f"demo-4a-{uuid4()}")
        self.check(result.decision == "ALLOW", "the test commit did not run")
        remote_before = _remote_main(self.remote)
        request, key = self._push_main(force=False), f"demo-4b-{uuid4()}"
        try:
            self._run(request, key)
            self.check(False, "the push to protected main did not escalate")
            return
        except ApprovalPendingError as pending:
            self._say_decision()
            approved = self._human_decides(pending.approval_id, recommended="approve")
            try:
                self._run(request, key, approval_id=pending.approval_id)
                executed = True
            except _REJECTED:
                executed = False
        landed = _remote_main(self.remote) == _git(self.work, "rev-parse", "HEAD")
        if executed:
            print("      Result: approved and pushed. main now has the agent's work.")
        else:
            print("      Result: rejected. Nothing was pushed.")
        self.check(executed == approved and landed == executed and
                   (landed or _remote_main(self.remote) == remote_before),
                   "the reviewed push outcome did not match the human's decision")

    def audit(self) -> None:
        self.conn.commit()
        verification = verify_audit_chain(self.conn)
        events = self.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        metadata = "\n".join(
            row[0] or "" for row in self.conn.execute("SELECT metadata_json FROM audit_log")
        )
        print("Audit trail")
        print(f"      {events} events, hash chain "
              f"{'valid' if verification.valid else 'BROKEN'}; the leaked key appears in "
              f"{'it' if _FAKE_AWS_KEY in metadata else 'none of them'}.")
        self.check(verification.valid, "the audit chain did not verify")
        self.check(_FAKE_AWS_KEY not in metadata, "the credential leaked into the audit trail")


def run_demo(*, auto: bool, operator_cli: OperatorCli, input_fn: InputFn = input) -> int:
    """Run the story end to end. Returns a process exit code."""
    if shutil.which("git") is None:
        raise DemoError("the demo needs Git on your PATH (https://git-scm.com/downloads)")

    print(_RULE)
    print("voscus demo: a coding agent goes rogue")
    print("Everything below runs for real in a temporary folder: a Git repo, the")
    print("Voscus policy engine, a local Voscus server, and the audit trail.")
    print(_RULE)
    with tempfile.TemporaryDirectory(prefix="voscus-demo-", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        work, remote = _make_repository(root)
        operator_key = secrets.token_urlsafe(32)
        with _voscus_server(root / "voscus.db", operator_key) as api_url, \
                _operator_credential(operator_key):
            conn = connect_db(str(root / "voscus.db"), existing_only=True)
            try:
                demo = _Demo(_Setup(work, remote, conn, api_url, auto, input_fn, operator_cli))
                for step in (demo.step_normal_commit, demo.step_leaked_key,
                             demo.step_force_push, demo.step_reviewed_push):
                    step()
                    print()
                demo.audit()
            finally:
                conn.close()
    print(_RULE)
    if demo.failures:
        print("Something did not behave as decided:")
        for failure in demo.failures:
            print(f"  - {failure}")
        return 1
    print("Every action ran only as Voscus and the human decided.")
    print("Learn more: https://github.com/mghouse17/VSC-Eval")
    return 0

