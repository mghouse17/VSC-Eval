"""End-to-end integration: audit lifecycle, policy rules, drift, concurrency."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

from voscus.capabilities import ActorIdentity
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.store import connect_db, initialize_db
from voscus.engine.policy_engine import evaluate_policy, load_policy_file
from voscus.guarded_shell import GuardedShell, GuardedShellConfig, NetworkDeclaration
from voscus.guarded_shell import normalizer, preflight
from voscus.guarded_shell.authorization import CapabilityRegistry
from voscus.guarded_shell.errors import AuthorizationRequiredError, UnsupportedShellBehaviorError
from voscus.guarded_shell.models import ShellActionRequest
from tests.guarded_shell_support import (
    ACTOR,
    APPROVER,
    PYEXE,
    make_config,
    make_inspector,
    make_shell,
)


def _events(conn) -> list[str]:
    return [
        r[0] for r in conn.execute(
            "SELECT event_type FROM audit_log ORDER BY rowid"
        ).fetchall()
    ]


def _all_metadata(conn) -> str:
    return "\n".join(
        r[0] or "" for r in conn.execute("SELECT metadata_json FROM audit_log").fetchall()
    )


def test_allow_lifecycle_audited_and_chain_valid(tmp_path: Path):
    shell, conn = make_shell(tmp_path)
    shell.run(PYEXE, ["--version"], actor=ACTOR)
    events = _events(conn)
    assert "guarded_shell_evaluated" in events
    assert events.index("guarded_shell_evaluated") < events.index(
        "guarded_shell_execution_started"
    )
    assert "guarded_shell_executed" in events
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_preflight_rejection_audited(tmp_path: Path):
    shell, conn = make_shell(tmp_path)
    with pytest.raises(UnsupportedShellBehaviorError):
        shell.run("bash", ["-c", "echo hi"], actor=ACTOR)
    assert "guarded_shell_preflight_rejected" in _events(conn)


def test_escalate_lifecycle_audited(tmp_path: Path):
    shell, conn = make_shell(tmp_path)
    with pytest.raises(AuthorizationRequiredError):
        shell.run(PYEXE, ["--version"], actor=ACTOR,
                  declared_network=NetworkDeclaration(required=True))
    events = _events(conn)
    assert events.index("guarded_shell_evaluated") < events.index(
        "guarded_shell_authorization_required"
    )


def test_no_secrets_in_audit(tmp_path: Path):
    marker = "SUPER_SECRET_TOKEN_VALUE_XYZ"
    shell, conn = make_shell(tmp_path)
    try:
        shell.run(
            PYEXE, ["--version"], actor=ACTOR,
            environment={"API_TOKEN": marker},
            declared_network=NetworkDeclaration(required=True),
        )
    except AuthorizationRequiredError:
        pass
    conn.commit()
    assert marker not in _all_metadata(conn)


# --- per-policy-rule matching via the production loader (exact IDs) ---

def _decide(tmp_path, executable, arguments=(), *, allowed=None, **req_kw):
    cfg = make_config(
        tmp_path,
        allowed_executables=(
            allowed if allowed is not None else {os.path.normcase(PYEXE): None}
        ),
    )
    req = ShellActionRequest(executable=executable, arguments=tuple(arguments), **req_kw)
    assessment = preflight.assess(req, ACTOR, cfg, git_inspector=make_inspector())
    action, _obs = normalizer.build_action_and_observation(assessment)
    return evaluate_policy(action, load_policy_file("policies/shell.yaml"))


def test_rule_untrusted_executable(tmp_path: Path):
    result = _decide(tmp_path, PYEXE, ["--version"], allowed={})  # not allowlisted
    assert result.decision.value == "ESCALATE"
    assert "shell-approval-untrusted-executable" in result.matched_rules


def test_rule_network(tmp_path: Path):
    result = _decide(tmp_path, PYEXE, ["--version"],
                     declared_network=NetworkDeclaration(required=True))
    assert "shell-approval-network" in result.matched_rules


def test_rule_filesystem_and_sensitive(tmp_path: Path):
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "x.yaml").write_text("x")
    result = _decide(tmp_path, PYEXE, ["--version"],
                     declared_paths=("policies/x.yaml",))
    assert "shell-approval-filesystem-mutation" in result.matched_rules
    assert "shell-approval-sensitive-path" in result.matched_rules


def test_rule_protected_voscus_hard_block(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    result = _decide(tmp_path, PYEXE, ["--version"], declared_paths=(".git/config",))
    assert result.decision.value == "BLOCK"
    assert "shell-block-protected-voscus" in result.matched_rules


def test_rule_warn_build(tmp_path: Path):
    import shutil  # noqa: PLC0415

    exe = tmp_path.parent / ("make.exe" if os.name == "nt" else "make")
    shutil.copy(PYEXE, exe)
    if os.name != "nt":
        os.chmod(exe, 0o755)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(str(exe)): None})
    req = ShellActionRequest(executable=str(exe), arguments=())
    assessment = preflight.assess(req, ACTOR, cfg, git_inspector=make_inspector())
    action, _obs = normalizer.build_action_and_observation(assessment)
    result = evaluate_policy(action, load_policy_file("policies/shell.yaml"))
    assert result.decision.value == "WARN"
    assert "shell-warn-build" in result.matched_rules


# --- migration 011 + concurrency ---

def test_migration_011_preserves_chain_and_appends_shell_events():
    conn = connect_db(":memory:")
    initialize_db(conn)  # applies through 011
    from voscus.db.store import append_audit_event  # noqa: PLC0415

    for et in ("guarded_shell_preflight_rejected", "guarded_shell_evaluated",
               "guarded_shell_blocked", "guarded_shell_authorization_required",
               "guarded_shell_execution_started", "guarded_shell_executed",
               "guarded_shell_failed"):
        append_audit_event(conn, event_type=et, actor_type="system", actor_id="a",
                           metadata={"e": et})
    conn.commit()
    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 7


def test_concurrent_shared_capability_single_execution(tmp_path: Path):
    (tmp_path / "target").mkdir()
    db_path = tmp_path / "voscus.db"
    config = GuardedShellConfig.for_workspace(
        str(tmp_path), allowed_executables={os.path.normcase(PYEXE): None}
    )
    registry = CapabilityRegistry()
    inspector = make_inspector()

    main_conn = connect_db(str(db_path))
    initialize_db(main_conn)
    gsh_main = GuardedShell(main_conn, config=config, registry=registry,
                            git_inspector=inspector)
    try:
        gsh_main.run(PYEXE, ["--version"], actor=ACTOR,
                     declared_network=NetworkDeclaration(required=True))
        pytest.fail("expected ESCALATE")
    except AuthorizationRequiredError as exc:
        capability = gsh_main.authorize(exc.assessment, approver=APPROVER)
    main_conn.commit()
    main_conn.close()

    barrier = threading.Barrier(2)
    results: dict[str, str] = {}
    lock = threading.Lock()

    def worker(name: str) -> None:
        conn = connect_db(str(db_path))
        gsh = GuardedShell(conn, config=config, registry=registry,
                           git_inspector=inspector)
        barrier.wait()
        try:
            gsh.run(PYEXE, ["--version"], actor=ACTOR,
                    declared_network=NetworkDeclaration(required=True),
                    capability=capability)
            with lock:
                results[name] = "success"
        except Exception as exc:  # noqa: BLE001
            with lock:
                results[name] = type(exc).__name__
        finally:
            conn.commit()
            conn.close()

    threads = [threading.Thread(target=worker, args=(f"t{i}",)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    outcomes = sorted(results.values())
    assert outcomes.count("success") == 1
    assert outcomes.count("AuthorizationAlreadyUsedError") == 1

    verify = connect_db(str(db_path))
    try:
        started = verify.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type='guarded_shell_execution_started'"
        ).fetchone()[0]
    finally:
        verify.close()
    assert started == 1
