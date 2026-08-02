"""End-to-end outer-operation idempotency at the three guarded facades."""

from __future__ import annotations

import hashlib
import inspect
import json
import threading

import pytest

from tests.approval_flow_support import approve
from tests.guarded_files_support import AGENT, make_config as make_fs_config, make_gfs
from tests.guarded_git_support import (
    ACTOR as GIT_ACTOR,
    GIT_AVAILABLE,
    git as run_git,
    make_guarded_git,
    make_repo,
    stage,
)
from tests.guarded_shell_support import (
    ACTOR as SHELL_ACTOR,
    PYEXE,
    make_config as make_shell_config,
    make_inspector as make_shell_inspector,
    make_shell,
)
from voscus.db.operation_ledger import LedgerConflictError
from voscus.db.operation_ledger import claim as ledger_claim
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files import GuardedFilesystem
from voscus.agent_runtime import AgentRuntime, FilesystemRuntimeConnector
from voscus.guarded_git import GuardedGit
from voscus.guarded_shell import GuardedShell
from voscus.guarded_shell.errors import AuthorizationRequiredError as ShellApprovalRequired


def _assert_complete_operation_linkage(conn, operation_key, *, expects_approval=False):
    """Prove the outer identity joins every durable governance record."""
    ledger = conn.execute(
        "SELECT principal_id, project_id, action_id, decision_id, approval_id, "
        "execution_id FROM operation_ledger WHERE idempotency_key = ?",
        (operation_key,),
    ).fetchone()
    assert ledger is not None
    principal_id, project_id, action_id, decision_id, approval_id, execution_id = ledger
    assert principal_id and project_id
    assert conn.execute(
        "SELECT agent_id FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()[0] == principal_id
    assert conn.execute(
        "SELECT action_id FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()[0] == action_id
    execution = conn.execute(
        "SELECT action_id, decision_id, approval_id, idempotency_key "
        "FROM executions WHERE execution_id = ?",
        (execution_id,),
    ).fetchone()
    assert tuple(execution) == (
        action_id, decision_id, approval_id, operation_key,
    )
    if expects_approval:
        assert conn.execute(
            "SELECT decision_id FROM escalations WHERE escalation_id = ?",
            (approval_id,),
        ).fetchone()[0] == decision_id
    else:
        assert approval_id is None

    expected_digest = hashlib.sha256(operation_key.encode("utf-8")).hexdigest()
    events = conn.execute(
        "SELECT action_id, decision_id, escalation_id, execution_id, metadata_json "
        "FROM audit_log WHERE event_type LIKE 'operation_ledger_%'"
    ).fetchall()
    matching = []
    for event in events:
        metadata = json.loads(event[4])
        if metadata.get("operation_key_sha256") == expected_digest:
            matching.append(event)
            assert operation_key not in event[4]
            assert metadata["principal_id"] == principal_id
            assert metadata["project_scope"] == project_id
    assert matching
    assert any(
        event[0] == action_id and event[1] == decision_id
        and event[3] == execution_id
        for event in matching
    )


def test_filesystem_replay_and_conflict_do_not_repeat_mutation(tmp_path):
    fs, conn = make_gfs(tmp_path)
    secret_marker = "RAW_CONTENT_MUST_NOT_ENTER_LEDGER"
    first = fs.write(
        "one.txt", secret_marker, actor=AGENT, operation_key="fs-key"
    )
    replay = fs.write(
        "one.txt", secret_marker, actor=AGENT, operation_key="fs-key"
    )

    assert replay.new_sha256 == first.new_sha256
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    _assert_complete_operation_linkage(conn, "fs-key")
    ledger_blob = " ".join(
        str(value) for row in conn.execute("SELECT * FROM operation_ledger")
        for value in tuple(row) if value is not None
    )
    assert secret_marker not in ledger_blob
    with pytest.raises(LedgerConflictError):
        fs.write("two.txt", "two", actor=AGENT, operation_key="fs-key")


def test_operation_key_is_required_at_runtime_and_every_facade_boundary():
    methods = (
        AgentRuntime.execute,
        GuardedFilesystem.read, GuardedFilesystem.write, GuardedFilesystem.delete,
        GuardedFilesystem.mkdir, GuardedFilesystem.rename, GuardedFilesystem.move,
        GuardedShell.run, GuardedGit.stage, GuardedGit.commit, GuardedGit.push,
    )
    for method in methods:
        parameter = inspect.signature(method).parameters["operation_key"]
        assert parameter.default is inspect.Parameter.empty, method


def test_filesystem_expired_preflight_lease_is_fenced_and_resumed(tmp_path):
    database = tmp_path / "takeover.db"
    conn = connect_db(str(database))
    initialize_db(conn)
    config = make_fs_config(tmp_path)
    connector = FilesystemRuntimeConnector(config)
    from voscus.guarded_files.models import (  # noqa: PLC0415
        FilesystemActionRequest,
        FilesystemOperation,
    )
    request = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="takeover.txt", content="one"
    )
    with conn:
        first = ledger_claim(
            conn, principal_id=AGENT.actor_id, project_id=None,
            operation="agent_runtime:guarded_files", idempotency_key="takeover-key",
            request_fingerprint=connector.outer_request_fingerprint(request),
            actor_id=AGENT.actor_id, lease_owner="dead-worker", lease_seconds=-1,
        )
    fs = GuardedFilesystem(conn, config=config)
    result = fs.write(
        "takeover.txt", "one", actor=AGENT, operation_key="takeover-key"
    )

    row = conn.execute(
        "SELECT status, fencing_token FROM operation_ledger WHERE idempotency_key = ?",
        ("takeover-key",),
    ).fetchone()
    assert result.new_size == 3
    assert tuple(row) == ("succeeded", first.row.fencing_token + 1)


def test_filesystem_concurrent_same_key_has_one_dispatch(tmp_path):
    database = tmp_path / "outer.db"
    seed = connect_db(str(database))
    initialize_db(seed)
    seed.close()
    config = make_fs_config(tmp_path)
    barrier = threading.Barrier(2)
    outcomes: list[str] = []

    def invoke() -> None:
        connection = connect_db(str(database))
        fs = GuardedFilesystem(connection, config=config)
        barrier.wait()
        try:
            fs.write("one.txt", "one", actor=AGENT, operation_key="race-key")
            outcomes.append("result")
        except Exception as exc:  # one live owner is an expected typed outcome
            outcomes.append(getattr(exc, "code", type(exc).__name__))
        finally:
            connection.close()

    workers = [threading.Thread(target=invoke) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    assert outcomes.count("result") in {1, 2}  # in-progress loser or terminal replay
    assert len(outcomes) == 2
    check = connect_db(str(database))
    assert check.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    check.close()
    assert tmp_path.joinpath("one.txt").read_text() == "one"


def test_shell_approval_resume_and_replay_spawn_once(tmp_path):
    script = tmp_path / "increment.py"
    script.write_text(
        "from pathlib import Path\n"
        "p = Path('counter')\n"
        "p.write_text((p.read_text() if p.exists() else '') + 'x')\n"
    )
    shell, conn = make_shell(tmp_path)
    kwargs = {
        "actor": SHELL_ACTOR,
        "working_directory": str(tmp_path),
        "declared_paths": ("counter",),
        "operation_key": "shell-key",
    }
    with pytest.raises(ShellApprovalRequired) as pending:
        shell.run(PYEXE, ("increment.py",), **kwargs)
    approve(conn, pending.value.approval_id)

    first = shell.run(
        PYEXE, ("increment.py",), approval_id=pending.value.approval_id, **kwargs
    )
    replay = shell.run(
        PYEXE, ("increment.py",), approval_id=pending.value.approval_id, **kwargs
    )

    assert first.exit_code == replay.exit_code == 0
    assert tmp_path.joinpath("counter").read_text() == "x"
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    _assert_complete_operation_linkage(conn, "shell-key", expects_approval=True)


def test_shell_concurrent_same_key_and_approval_spawn_once(tmp_path):
    script = tmp_path / "increment.py"
    script.write_text(
        "from pathlib import Path\n"
        "p = Path('counter')\n"
        "p.write_text((p.read_text() if p.exists() else '') + 'x')\n"
    )
    database = tmp_path / "shell-outer.db"
    seed = connect_db(str(database))
    initialize_db(seed)
    config = make_shell_config(tmp_path)
    seed_shell = GuardedShell(
        seed, config=config, git_inspector=make_shell_inspector()
    )
    common = {
        "actor": SHELL_ACTOR,
        "working_directory": str(tmp_path),
        "declared_paths": ("counter",),
        "operation_key": "shell-race-key",
    }
    with pytest.raises(ShellApprovalRequired) as pending:
        seed_shell.run(PYEXE, ("increment.py",), **common)
    approve(seed, pending.value.approval_id)

    barrier = threading.Barrier(2)
    outcomes: list[str] = []

    def invoke() -> None:
        connection = connect_db(str(database))
        shell = GuardedShell(
            connection, config=config, git_inspector=make_shell_inspector()
        )
        barrier.wait()
        try:
            shell.run(
                PYEXE, ("increment.py",),
                approval_id=pending.value.approval_id, **common,
            )
            outcomes.append("result")
        except Exception as exc:  # live-owner loser is expected
            outcomes.append(getattr(exc, "code", type(exc).__name__))
        finally:
            connection.close()

    workers = [threading.Thread(target=invoke) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    assert outcomes.count("result") in {1, 2}
    assert len(outcomes) == 2
    assert tmp_path.joinpath("counter").read_text() == "x"
    assert seed.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    _assert_complete_operation_linkage(
        seed, "shell-race-key", expects_approval=True
    )


@pytest.mark.skipif(not GIT_AVAILABLE, reason="git executable unavailable")
def test_git_commit_approval_resume_and_replay_commit_once(tmp_path):
    work, _bare = make_repo(tmp_path)
    stage(work, "one.txt")
    conn = connect_db(":memory:")
    initialize_db(conn)
    guarded = make_guarded_git(conn, work)
    first = guarded.commit(
        "one", actor=GIT_ACTOR, operation_key="git-key",
    )
    replay = guarded.commit(
        "one", actor=GIT_ACTOR, operation_key="git-key",
    )

    assert replay.head_after == first.head_after
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    _assert_complete_operation_linkage(conn, "git-key")


@pytest.mark.skipif(not GIT_AVAILABLE, reason="git executable unavailable")
def test_git_concurrent_same_key_commits_once(tmp_path):
    work, _bare = make_repo(tmp_path)
    stage(work, "one.txt")
    database = tmp_path / "git-outer.db"
    seed = connect_db(str(database))
    initialize_db(seed)
    barrier = threading.Barrier(2)
    outcomes: list[str] = []

    def invoke() -> None:
        connection = connect_db(str(database))
        guarded = make_guarded_git(connection, work)
        barrier.wait()
        try:
            guarded.commit(
                "one", actor=GIT_ACTOR, operation_key="git-race-key"
            )
            outcomes.append("result")
        except Exception as exc:  # live-owner loser is expected
            outcomes.append(getattr(exc, "code", type(exc).__name__))
        finally:
            connection.close()

    workers = [threading.Thread(target=invoke) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    assert outcomes.count("result") in {1, 2}
    assert len(outcomes) == 2
    assert int(run_git(work, "rev-list", "--count", "HEAD")) == 2
    assert seed.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    _assert_complete_operation_linkage(seed, "git-race-key")
