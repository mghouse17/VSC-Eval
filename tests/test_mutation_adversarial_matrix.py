"""Complete duplicate-prevention matrix for every guarded local mutation.

The production workflow proves that two callers share one end-to-end pipeline.
This suite closes the narrower audit gap: every concrete filesystem, shell, and
Git mutation is crossed with every idempotency failure boundary.  The table is
intentionally exhaustive and guarded against enum drift so adding a mutation
without adding evidence makes collection fail.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest

from tests.approval_flow_support import approve
from tests.guarded_files_support import (
    AGENT,
    make_config as make_files_config,
    not_a_repo_runner,
)
from tests.guarded_git_support import (
    ACTOR as GIT_ACTOR,
    GIT_AVAILABLE,
    git,
    make_config as make_git_config,
    make_repo,
    remote_oid,
    stage,
)
from tests.guarded_shell_support import (
    ACTOR as SHELL_ACTOR,
    PYEXE,
    make_config as make_shell_config,
    make_inspector as make_shell_inspector,
)
from scripts.release_evidence_manifest import (
    ADVERSARIAL_BOUNDARIES as BOUNDARIES,
    ADVERSARIAL_MUTATIONS as MUTATIONS,
)
from voscus.agent_runtime import FilesystemRuntimeConnector, ShellRuntimeConnector
from voscus.agent_runtime import runtime as runtime_module
from voscus.agent_runtime.errors import OperationOutcomeUnknownError
from voscus.db.operation_ledger import (
    LedgerConflictError,
    LedgerStaleOwnerError,
    LedgerStatus,
    claim as ledger_claim,
    transition as ledger_transition,
)
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files import GuardedFilesystem
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import (
    MUTATING_OPERATIONS,
    FilesystemActionRequest,
    FilesystemOperation,
)
from voscus.guarded_git import GitRuntimeConnector, GuardedGit
from voscus.guarded_git.models import (
    GitCommitRequest,
    GitOperation,
    GitPushRequest,
    GitPushUpdate,
    GitStageRequest,
)
from voscus.guarded_shell import GuardedShell
from voscus.guarded_shell.models import NetworkDeclaration, ShellActionRequest, StdinPolicy


_EXPECTED_MUTATIONS = (
    {f"filesystem.{operation.value}" for operation in MUTATING_OPERATIONS}
    | {"shell.execute"}
    | {f"git.{operation.value}" for operation in GitOperation}
)
if set(MUTATIONS) != _EXPECTED_MUTATIONS:
    raise AssertionError(
        "mutation adversarial matrix must enumerate every guarded mutation"
    )


@dataclass
# pylint: disable=too-many-instance-attributes
class MutationHarness:
    """One concrete mutation row and its independently observable effect."""

    name: str
    database: Path
    connection: object
    actor_id: str
    connector_name: str
    request_fingerprint: str
    requires_approval: bool
    executed_event: str
    invoke: Callable[[object, str, str | None, bool], object]
    effect: Callable[[], object]
    expected_effect: object


def _database(path: Path):
    database = path / "matrix.db"
    connection = connect_db(str(database))
    initialize_db(connection)
    return database, connection


def _filesystem_harness(tmp_path: Path, name: str) -> MutationHarness:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database, connection = _database(tmp_path)
    config = make_files_config(workspace)
    operation = FilesystemOperation(name.split(".", 1)[1])

    if operation is FilesystemOperation.WRITE:
        request = FilesystemActionRequest(
            operation=operation, path="target.txt", content="one"
        )
        alternate = FilesystemActionRequest(
            operation=operation, path="target.txt", content="two"
        )
        expected = "one"

        def effect():
            return workspace.joinpath("target.txt").read_text()
    elif operation is FilesystemOperation.DELETE:
        workspace.joinpath("target.txt").write_text("one")
        workspace.joinpath("alternate.txt").write_text("two")
        request = FilesystemActionRequest(operation=operation, path="target.txt")
        alternate = FilesystemActionRequest(operation=operation, path="alternate.txt")
        expected = False

        def effect():
            return workspace.joinpath("target.txt").exists()
    elif operation is FilesystemOperation.MKDIR:
        request = FilesystemActionRequest(operation=operation, path="target")
        alternate = FilesystemActionRequest(operation=operation, path="alternate")
        expected = True

        def effect():
            return workspace.joinpath("target").is_dir()
    else:
        workspace.joinpath("source.txt").write_text("one")
        destination = "renamed.txt" if operation is FilesystemOperation.RENAME else "moved.txt"
        request = FilesystemActionRequest(
            operation=operation, path="source.txt", destination=destination
        )
        alternate = FilesystemActionRequest(
            operation=operation, path="source.txt", destination="alternate.txt"
        )
        expected = (False, "one")

        def effect():
            return (
                workspace.joinpath("source.txt").exists(),
                workspace.joinpath(destination).read_text(),
            )

    connector = FilesystemRuntimeConnector(
        config, git_inspector=GitInspector(not_a_repo_runner)
    )

    def invoke(conn, key: str, approval_id: str | None, use_alternate: bool):
        selected = alternate if use_alternate else request
        facade = GuardedFilesystem(
            conn, config=config, git_inspector=GitInspector(not_a_repo_runner)
        )
        kwargs = {"actor": AGENT, "operation_key": key, "approval_id": approval_id}
        if selected.operation is FilesystemOperation.WRITE:
            return facade.write(selected.path, selected.content, **kwargs)
        if selected.operation is FilesystemOperation.DELETE:
            return facade.delete(selected.path, **kwargs)
        if selected.operation is FilesystemOperation.MKDIR:
            return facade.mkdir(selected.path, **kwargs)
        if selected.operation is FilesystemOperation.RENAME:
            return facade.rename(selected.path, selected.destination, **kwargs)
        return facade.move(selected.path, selected.destination, **kwargs)

    return MutationHarness(
        name=name,
        database=database,
        connection=connection,
        actor_id=AGENT.actor_id,
        connector_name=connector.name,
        request_fingerprint=connector.outer_request_fingerprint(request),
        requires_approval=operation is FilesystemOperation.DELETE,
        executed_event="guarded_fs_executed",
        invoke=invoke,
        effect=effect,
        expected_effect=expected,
    )


def _shell_harness(tmp_path: Path) -> MutationHarness:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script = workspace / "increment.py"
    script.write_text(
        "from pathlib import Path\n"
        "p = Path('counter.txt')\n"
        "p.write_text((p.read_text() if p.exists() else '') + 'x')\n"
    )
    database, connection = _database(tmp_path)
    config = make_shell_config(workspace)
    request = ShellActionRequest(
        executable=PYEXE,
        arguments=("increment.py",),
        working_directory=str(workspace),
        declared_paths=("counter.txt",),
        declared_network=NetworkDeclaration(),
        stdin_policy=StdinPolicy(),
    )
    connector = ShellRuntimeConnector(config, git_inspector=make_shell_inspector())

    def invoke(conn, key: str, approval_id: str | None, use_alternate: bool):
        arguments = ("increment.py", "alternate") if use_alternate else ("increment.py",)
        return GuardedShell(
            conn, config=config, git_inspector=make_shell_inspector()
        ).run(
            PYEXE,
            arguments,
            actor=SHELL_ACTOR,
            operation_key=key,
            working_directory=str(workspace),
            declared_paths=("counter.txt",),
            approval_id=approval_id,
        )

    return MutationHarness(
        name="shell.execute",
        database=database,
        connection=connection,
        actor_id=SHELL_ACTOR.actor_id,
        connector_name=connector.name,
        request_fingerprint=connector.outer_request_fingerprint(request),
        requires_approval=True,
        executed_event="guarded_shell_executed",
        invoke=invoke,
        effect=lambda: workspace.joinpath("counter.txt").read_text(),
        expected_effect="x",
    )


def _git_harness(tmp_path: Path, name: str) -> MutationHarness:
    work, bare = make_repo(tmp_path)
    database, connection = _database(tmp_path)
    config = make_git_config(work)
    operation = GitOperation(name.split(".", 1)[1])

    if operation is GitOperation.STAGE:
        work.joinpath("agent.txt").write_text("approved bytes\n")
        work.joinpath("alternate.txt").write_text("alternate bytes\n")
        request = GitStageRequest(paths=("agent.txt",))
        alternate = GitStageRequest(paths=("alternate.txt",))
        expected = "approved bytes\n"

        def effect():
            return git(work, "show", ":agent.txt")
    elif operation is GitOperation.COMMIT:
        stage(work, "agent.txt", "approved bytes\n")
        request = GitCommitRequest(message="matrix commit")
        alternate = GitCommitRequest(message="different commit")
        expected = "2"

        def effect():
            return git(work, "rev-list", "--count", "HEAD").strip()
    else:
        git(work, "branch", "feature")
        request = GitPushRequest(
            remote="origin",
            updates=(GitPushUpdate(
                source_ref="feature", destination_ref="refs/heads/feature"
            ),),
        )
        alternate = GitPushRequest(
            remote="origin",
            updates=(GitPushUpdate(
                source_ref="feature", destination_ref="refs/heads/alternate"
            ),),
        )
        expected = git(work, "rev-parse", "feature").strip()

        def effect():
            return remote_oid(bare, "refs/heads/feature")

    connector = GitRuntimeConnector(config)

    def invoke(conn, key: str, approval_id: str | None, use_alternate: bool):
        selected = alternate if use_alternate else request
        facade = GuardedGit(conn, config=config)
        if isinstance(selected, GitStageRequest):
            return facade.stage(
                selected.paths,
                actor=GIT_ACTOR,
                operation_key=key,
                approval_id=approval_id,
            )
        if isinstance(selected, GitCommitRequest):
            return facade.commit(
                selected.message,
                actor=GIT_ACTOR,
                operation_key=key,
                approval_id=approval_id,
            )
        update = selected.updates[0]
        return facade.push(
            selected.remote,
            update.source_ref,
            update.destination_ref,
            actor=GIT_ACTOR,
            operation_key=key,
            approval_id=approval_id,
        )

    return MutationHarness(
        name=name,
        database=database,
        connection=connection,
        actor_id=GIT_ACTOR.actor_id,
        connector_name=connector.name,
        request_fingerprint=connector.outer_request_fingerprint(request),
        requires_approval=operation is GitOperation.STAGE,
        executed_event="guarded_git_executed",
        invoke=invoke,
        effect=effect,
        expected_effect=expected,
    )


def _build_harness(tmp_path: Path, mutation: str) -> MutationHarness:
    if mutation.startswith("filesystem."):
        return _filesystem_harness(tmp_path, mutation)
    if mutation == "shell.execute":
        return _shell_harness(tmp_path)
    if not GIT_AVAILABLE:
        pytest.skip("git executable unavailable")
    return _git_harness(tmp_path, mutation)


def _approval(harness: MutationHarness, key: str) -> str | None:
    if not harness.requires_approval:
        return None
    with pytest.raises(Exception) as pending:  # facade-specific typed exception
        harness.invoke(harness.connection, key, None, False)
    approval_id = getattr(pending.value, "approval_id", None)
    assert approval_id, f"{harness.name} did not return a persisted approval"
    approve(harness.connection, approval_id)
    return approval_id


def _assert_one_dispatch(harness: MutationHarness) -> None:
    assert harness.effect() == harness.expected_effect
    assert harness.connection.execute(
        "SELECT COUNT(*) FROM executions"
    ).fetchone()[0] == 1
    assert harness.connection.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = ?",
        (harness.executed_event,),
    ).fetchone()[0] == 1


def _run_sequential_replay(harness: MutationHarness, key: str) -> None:
    approval_id = _approval(harness, key)
    harness.invoke(harness.connection, key, approval_id, False)
    harness.invoke(harness.connection, key, approval_id, False)
    _assert_one_dispatch(harness)


def _run_conflicting_reuse(harness: MutationHarness, key: str) -> None:
    approval_id = _approval(harness, key)
    harness.invoke(harness.connection, key, approval_id, False)
    with pytest.raises(LedgerConflictError):
        harness.invoke(harness.connection, key, approval_id, True)
    _assert_one_dispatch(harness)


def _run_concurrent_replay(harness: MutationHarness, key: str) -> None:
    approval_id = _approval(harness, key)
    barrier = threading.Barrier(2, timeout=30)
    outcomes: list[str] = []

    def invoke() -> None:
        connection = connect_db(str(harness.database))
        try:
            barrier.wait()
            harness.invoke(connection, key, approval_id, False)
            outcomes.append("result")
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # One live-owner loser is an expected typed outcome in this race.
            outcomes.append(getattr(exc, "code", type(exc).__name__))
        finally:
            connection.close()

    workers = [threading.Thread(target=invoke) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
        assert not worker.is_alive()

    assert len(outcomes) == 2
    assert outcomes.count("result") in {1, 2}
    _assert_one_dispatch(harness)


def _run_expired_owner_takeover(harness: MutationHarness, key: str) -> None:
    with harness.connection:
        stale = ledger_claim(
            harness.connection,
            principal_id=harness.actor_id,
            project_id=None,
            operation=f"agent_runtime:{harness.connector_name}",
            idempotency_key=key,
            request_fingerprint=harness.request_fingerprint,
            actor_id=harness.actor_id,
            resource=harness.connector_name,
            lease_owner="expired-matrix-owner",
            lease_seconds=-1,
        ).row
    approval_id = _approval(harness, key)
    harness.invoke(harness.connection, key, approval_id, False)
    row = harness.connection.execute(
        "SELECT status, fencing_token FROM operation_ledger "
        "WHERE idempotency_key = ?",
        (key,),
    ).fetchone()
    assert row[0] == LedgerStatus.SUCCEEDED
    assert row[1] > stale.fencing_token
    with pytest.raises(LedgerStaleOwnerError):
        ledger_transition(
            harness.connection,
            stale,
            to_status=LedgerStatus.EVALUATED,
            expected_fencing_token=stale.fencing_token,
        )
    _assert_one_dispatch(harness)


def _run_post_dispatch_ambiguity(
    harness: MutationHarness, key: str, monkeypatch,
) -> None:
    approval_id = _approval(harness, key)
    original_transition = runtime_module.ledger_transition
    injected = {"failed": False}

    def fail_first_terminal(connection, row, *, to_status, **kwargs):
        if to_status == LedgerStatus.SUCCEEDED and not injected["failed"]:
            injected["failed"] = True
            raise RuntimeError("injected terminal ledger outage")
        return original_transition(connection, row, to_status=to_status, **kwargs)

    monkeypatch.setattr(runtime_module, "ledger_transition", fail_first_terminal)
    harness.invoke(harness.connection, key, approval_id, False)
    assert injected["failed"] is True
    assert harness.connection.execute(
        "SELECT status FROM operation_ledger WHERE idempotency_key = ?", (key,)
    ).fetchone()[0] == LedgerStatus.UNKNOWN
    with pytest.raises(OperationOutcomeUnknownError):
        harness.invoke(harness.connection, key, approval_id, False)
    _assert_one_dispatch(harness)


@pytest.mark.parametrize("mutation", MUTATIONS)
@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_every_mutation_boundary_prevents_duplicate_dispatch(
    tmp_path: Path, monkeypatch, mutation: str, boundary: str,
) -> None:
    """Exercise every cell in the guarded mutation × failure-boundary matrix."""
    harness = _build_harness(tmp_path, mutation)
    key = f"matrix:{mutation}:{boundary}"
    runners = {
        "sequential_replay": lambda: _run_sequential_replay(harness, key),
        "concurrent_replay": lambda: _run_concurrent_replay(harness, key),
        "conflicting_reuse": lambda: _run_conflicting_reuse(harness, key),
        "expired_owner_takeover": lambda: _run_expired_owner_takeover(harness, key),
        "post_dispatch_ambiguity": lambda: _run_post_dispatch_ambiguity(
            harness, key, monkeypatch
        ),
    }
    runners[boundary]()
