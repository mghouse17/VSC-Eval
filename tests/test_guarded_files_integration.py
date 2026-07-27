"""End-to-end integration tests: request → decision → execution → audit."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.db.audit_hash import verify_audit_chain
from voscus.engine.policy_engine import evaluate_policy, load_policy_file
from voscus.guarded_files import normalizer, preflight
from voscus.guarded_files.errors import (
    AuthorizationMismatchError,
    AuthorizationRequiredError,
    CredentialReadBlockedError,
    WorkspaceEscapeError,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.guarded_files_support import (
    AGENT,
    APPROVER,
    GIT_AVAILABLE,
    ScriptedGitRunner,
    git_add_commit,
    make_config,
    make_gfs,
    make_git_repo,
    not_a_repo_runner,
)


def _event_types(conn) -> list[str]:
    return [
        r[0]
        for r in conn.execute(
            "SELECT event_type FROM audit_log ORDER BY rowid"
        ).fetchall()
    ]


def _all_metadata(conn) -> str:
    rows = conn.execute("SELECT metadata_json FROM audit_log").fetchall()
    return "\n".join(r[0] or "" for r in rows)


def test_scenario_read_allow(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    gfs, conn = make_gfs(tmp_path)
    result = gfs.read("a.txt", actor=AGENT)
    assert result.decision == "WARN"  # reads warn-and-execute
    assert "guarded_fs_executed" in _event_types(conn)


def test_scenario_read_outside_denied(tmp_path: Path):
    gfs, conn = make_gfs(tmp_path)
    with pytest.raises(WorkspaceEscapeError):
        gfs.read("../../etc/passwd", actor=AGENT)
    assert "guarded_fs_preflight_rejected" in _event_types(conn)


def test_scenario_write_new_file(tmp_path: Path):
    gfs, _ = make_gfs(tmp_path)
    gfs.write("new.py", "print(1)\n", actor=AGENT)
    assert (tmp_path / "new.py").read_text() == "print(1)\n"


def test_scenario_overwrite_tracked_requires_approval(tmp_path: Path):
    (tmp_path / "a.txt").write_text("v1")
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    gfs, conn = make_gfs(tmp_path, runner=runner)
    with pytest.raises(AuthorizationRequiredError):
        gfs.write("a.txt", "v2", actor=AGENT, overwrite=True)
    assert "guarded_fs_authorization_required" in _event_types(conn)


def test_scenario_approve_and_execute_exact_content(tmp_path: Path):
    (tmp_path / "a.txt").write_text("v1")
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    gfs, _ = make_gfs(tmp_path, runner=runner)
    try:
        gfs.write("a.txt", "v2-exact", actor=AGENT, overwrite=True)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        result = gfs.write(
            "a.txt", "v2-exact", actor=AGENT, overwrite=True, capability=cap
        )
        assert result.overwrote is True
    assert (tmp_path / "a.txt").read_text() == "v2-exact"


def test_scenario_changed_content_after_approval_rejected(tmp_path: Path):
    (tmp_path / "a.txt").write_text("v1")
    gfs, _ = make_gfs(tmp_path)
    try:
        gfs.write("a.txt", "approved", actor=AGENT, overwrite=True)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        with pytest.raises(AuthorizationMismatchError):
            gfs.write("a.txt", "tampered", actor=AGENT, overwrite=True, capability=cap)


def test_scenario_delete_modified_tracked_escalates(tmp_path: Path):
    (tmp_path / "a.txt").write_text("data")
    runner = ScriptedGitRunner(
        toplevel=str(tmp_path), tracked=True, modified=True
    )
    gfs, _ = make_gfs(tmp_path, runner=runner)
    with pytest.raises(AuthorizationRequiredError):
        gfs.delete("a.txt", actor=AGENT)


def test_scenario_rename_to_outside_denied(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    with pytest.raises(WorkspaceEscapeError):
        gfs.rename("a.txt", "../escape.txt", actor=AGENT)
    assert "guarded_fs_preflight_rejected" in _event_types(conn)


def test_scenario_sensitive_credential_read_blocked(tmp_path: Path):
    (tmp_path / ".env").write_text("API_KEY=supersecret")
    gfs, conn = make_gfs(tmp_path)
    with pytest.raises(CredentialReadBlockedError):
        gfs.read(".env", actor=AGENT)
    assert "guarded_fs_preflight_rejected" in _event_types(conn)
    # The secret value must never appear in the audit trail.
    assert "supersecret" not in _all_metadata(conn)


def test_scenario_stale_state_rejected(tmp_path: Path):
    (tmp_path / "a.txt").write_text("original")
    gfs, _ = make_gfs(tmp_path)
    from voscus.guarded_files.errors import PreflightStaleError  # noqa: PLC0415

    try:
        gfs.delete("a.txt", actor=AGENT)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=APPROVER)
        (tmp_path / "a.txt").write_text("changed")
        with pytest.raises(PreflightStaleError):
            gfs.delete("a.txt", actor=AGENT, capability=cap)


def test_scenario_denied_and_failed_are_audited_and_chain_valid(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    gfs, conn = make_gfs(tmp_path)
    gfs.read("a.txt", actor=AGENT)  # executed
    with pytest.raises(WorkspaceEscapeError):
        gfs.read("../x", actor=AGENT)  # preflight rejected
    events = _event_types(conn)
    assert "guarded_fs_evaluated" in events
    assert "guarded_fs_executed" in events
    assert "guarded_fs_preflight_rejected" in events
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_scenario_no_file_contents_in_audit(tmp_path: Path):
    marker = "TOP_SECRET_CONTENT_MARKER_42"
    gfs, conn = make_gfs(tmp_path)
    gfs.write("note.txt", f"line with {marker}", actor=AGENT)
    conn.commit()
    assert marker not in _all_metadata(conn)


# --- policy rule matching (production loader) ---

@pytest.mark.parametrize(
    ("op", "kwargs", "expected_rule"),
    [
        (FilesystemOperation.READ, {}, "fs-warn-read"),
        (FilesystemOperation.WRITE, {"content": "x"}, "fs-warn-new-write"),
    ],
)
def test_policy_rules_match_via_production_loader(tmp_path, op, kwargs, expected_rule):
    (tmp_path / "a.txt").write_text("x") if op is FilesystemOperation.READ else None
    cfg = make_config(tmp_path)
    path = "a.txt" if op is FilesystemOperation.READ else "b.txt"
    req = FilesystemActionRequest(operation=op, path=path, **kwargs)
    assessment = preflight.assess(
        req, AGENT, cfg, git_inspector=GitInspector(not_a_repo_runner)
    )
    action, _obs = normalizer.build_action_and_observation(assessment)
    policy_set = load_policy_file("policies/filesystem.yaml")
    result = evaluate_policy(action, policy_set)
    assert expected_rule in result.matched_rules


def test_policy_multi_match_resolves_to_strongest(tmp_path: Path):
    # A recursive MOVE of a Git-tracked directory-with-descendants under
    # policies/ over an existing destination is simultaneously overwrite +
    # recursive + tracked + git-sensitive + sensitive + multi-entry. All live at
    # the require_approval level, so it resolves deterministically to ESCALATE
    # with exactly those production rule IDs and NO warn rule contributing.
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "subdir").mkdir()
    (tmp_path / "policies" / "subdir" / "a.yaml").write_text("x")
    (tmp_path / "policies" / "subdir" / "b.yaml").write_text("y")
    (tmp_path / "policies" / "dest").mkdir()
    cfg = make_config(tmp_path)
    runner = ScriptedGitRunner(
        toplevel=str(tmp_path), tracked=True, descendant_count=2
    )
    req = FilesystemActionRequest(
        operation=FilesystemOperation.MOVE, path="policies/subdir",
        destination="policies/dest", overwrite=True, recursive=True,
    )
    assessment = preflight.assess(req, AGENT, cfg, git_inspector=GitInspector(runner))
    action, _obs = normalizer.build_action_and_observation(assessment)
    policy_set = load_policy_file("policies/filesystem.yaml")
    result = evaluate_policy(action, policy_set)
    assert result.decision.value == "ESCALATE"
    assert set(result.matched_rules) == {
        "fs-approval-overwrite",
        "fs-approval-recursive",
        "fs-approval-git-tracked",
        "fs-approval-git-sensitive-mutation",
        "fs-approval-sensitive-path",
        "fs-approval-multiple-entries",
    }
    # No warn-level rule contributes to the final decision (evaluation returns at
    # the require_approval level).
    assert not any(rule.startswith("fs-warn-") for rule in result.matched_rules)


def _outcome_events(conn) -> list[str]:
    return _event_types(conn)


def test_evaluated_precedes_allow(tmp_path: Path):
    (tmp_path / "s.txt").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    gfs.rename("s.txt", "d.txt", actor=AGENT)  # ALLOW
    events = _outcome_events(conn)
    assert events.index("guarded_fs_evaluated") < events.index("guarded_fs_executed")


def test_evaluated_precedes_warn(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    gfs.read("a.txt", actor=AGENT)  # WARN
    events = _outcome_events(conn)
    assert "guarded_fs_evaluated" in events
    assert events.index("guarded_fs_evaluated") < events.index("guarded_fs_executed")


def test_evaluated_precedes_escalate(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    gfs, conn = make_gfs(tmp_path)
    with pytest.raises(AuthorizationRequiredError):
        gfs.write("a.txt", "y", actor=AGENT, overwrite=True)  # ESCALATE
    events = _outcome_events(conn)
    assert events.index("guarded_fs_evaluated") < events.index(
        "guarded_fs_authorization_required"
    )


def test_evaluated_precedes_block(tmp_path: Path):
    # A reachable policy BLOCK via an injected filesystem policy that hard-blocks
    # reads; confirms evaluated precedes guarded_fs_blocked.
    from voscus.engine.policy_engine import load_policy_yaml  # noqa: PLC0415
    from voscus.policy_provider import PolicyProvider  # noqa: PLC0415
    from voscus.db.store import connect_db, initialize_db  # noqa: PLC0415
    from voscus.guarded_files import GuardedFilesystem  # noqa: PLC0415
    from voscus.guarded_files.errors import OperationBlockedError  # noqa: PLC0415

    block_yaml = """
schema_version: "0.2.0"
policy_version: "test-block"
name: "block-fs-reads"
source: "test"
hard_blocks:
  - id: "block-fs-read"
    conditions:
      target_system: "filesystem"
      payload.requested.operation: "read"
    reason: "reads are blocked for this test"
"""
    (tmp_path / "a.txt").write_text("x")
    cfg = make_config(tmp_path)
    conn = connect_db(":memory:")
    initialize_db(conn)
    provider = PolicyProvider(path="test", policy_set=load_policy_yaml(block_yaml))
    gfs = GuardedFilesystem(
        conn, config=cfg, policy_provider=provider,
        git_inspector=GitInspector(not_a_repo_runner),
    )
    with pytest.raises(OperationBlockedError):
        gfs.read("a.txt", actor=AGENT)
    events = _event_types(conn)
    assert events.index("guarded_fs_evaluated") < events.index("guarded_fs_blocked")  # several rules matched at the level


@pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")
def test_real_git_repo_tracked_file_escalates(tmp_path: Path):
    make_git_repo(tmp_path)
    (tmp_path / "tracked.txt").write_text("v1")
    git_add_commit(tmp_path, "tracked.txt")
    # Use the real default git inspector (no injected runner).
    from voscus.db.store import connect_db, initialize_db  # noqa: PLC0415
    from voscus.guarded_files import GuardedFilesystem  # noqa: PLC0415

    conn = connect_db(":memory:")
    initialize_db(conn)
    gfs = GuardedFilesystem(conn, config=make_config(tmp_path))
    with pytest.raises(AuthorizationRequiredError):
        gfs.write("tracked.txt", "v2", actor=AGENT, overwrite=True)
