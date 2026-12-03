"""Provenance reconstruction: rebuild every agent workflow from Voscus's records.

Generates workflows against the real Voscus server over HTTP with the real SDK.
Each workflow is one Session containing one Run that performs one to three
guarded filesystem actions, chosen so every outcome occurs:

* new file write / new directory   -> WARN, executes automatically
* overwrite an existing file       -> ESCALATE, a named operator approves, executes
* overwrite an existing file       -> ESCALATE, a named operator rejects, never executes
* write content holding a credential -> BLOCK, never executes

The generator keeps its own ground truth. Reconstruction then ignores it and
reads only the server's database: the hash-chained audit log supplies Session,
Run, Action, Decision, Approval and Execution events and the final outcome; the
``actions`` table supplies the one link the audit snapshot does not carry
(which Run an Action belongs to). A workflow counts as reconstructed only if
every layer matches the ground truth exactly.

    python -m benchmarks.provenance_reconstruction --workflows 5000
"""

# Benchmark scripts favour one readable top-to-bottom flow over small helpers.
# pylint: disable=too-many-locals,too-many-branches,too-many-return-statements
# pylint: disable=too-many-arguments

from __future__ import annotations

import argparse
import json
import logging
import random
import sqlite3
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from benchmarks import live_server
from voscus.db.audit_hash import verify_audit_chain
from voscus_sdk import (
    FilesystemMkdir, FilesystemWrite, RunStatus, VoscusApprovalPendingError,
    VoscusApprovalRejectedError, VoscusClient, VoscusConflictError, VoscusOperatorClient,
)

# AWS's documented, non-functional example key: enough to trip the credential rule.
_FAKE_CREDENTIAL = b"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"

KINDS = ("write", "mkdir", "overwrite_approved", "overwrite_rejected", "secret_write")
KIND_WEIGHTS = (45, 15, 15, 10, 15)
EXPECTED = {
    # kind: (decision, approval outcome, execution status, guarded fs outcome event)
    "write": ("WARN", None, "succeeded", "guarded_fs_executed"),
    "mkdir": ("WARN", None, "succeeded", "guarded_fs_executed"),
    "overwrite_approved": ("ESCALATE", "approved", "succeeded", "guarded_fs_executed"),
    "overwrite_rejected": ("ESCALATE", "rejected", None, None),
    "secret_write": ("BLOCK", None, None, "guarded_fs_blocked"),
}


@dataclass
class TruthAction:
    """What the generator did for one action."""

    path: str
    kind: str


@dataclass
class TruthWorkflow:
    """What the generator did for one workflow."""

    session_id: str
    run_id: str
    run_status: str
    actions: list[TruthAction] = field(default_factory=list)


def _perform(client: VoscusClient, operator: VoscusOperatorClient, workspace: Path,
             kind: str, path: str, key: str, session_id: str, run_id: str) -> bool:
    """Run one action through Voscus; return True when it executed."""
    linkage = {"idempotency_key": key, "session_id": session_id, "run_id": run_id}
    if kind == "write":
        client.filesystem.execute(FilesystemWrite(path=path, content=b"ok\n"), **linkage)
        return True
    if kind == "mkdir":
        client.filesystem.execute(FilesystemMkdir(path=path), **linkage)
        return True
    if kind == "secret_write":
        try:
            client.filesystem.execute(FilesystemWrite(path=path, content=_FAKE_CREDENTIAL),
                                      **linkage)
        except VoscusConflictError as exc:
            if exc.code == "operation_blocked":
                return False
            raise
        raise AssertionError(f"credential write to {path} was not blocked")
    # Overwrites: the file already exists (seeded outside Voscus), so policy escalates.
    (workspace / path).write_bytes(b"original\n")
    request = FilesystemWrite(path=path, content=b"replacement\n", overwrite=True)
    approval_id: str | None = None
    try:
        client.filesystem.execute(request, **linkage)
    except VoscusApprovalPendingError as pending:
        approval_id = pending.approval_id
    if approval_id is None:
        raise AssertionError(f"overwrite of {path} was not escalated")
    if kind == "overwrite_approved":
        operator.approvals.approve(approval_id, reason="benchmark approval")
        client.filesystem.execute(
            FilesystemWrite(path=path, content=b"replacement\n", overwrite=True,
                            approval_id=approval_id), **linkage)
        return True
    operator.approvals.reject(approval_id, reason="benchmark rejection")
    try:
        client.filesystem.execute(
            FilesystemWrite(path=path, content=b"replacement\n", overwrite=True,
                            approval_id=approval_id), **linkage)
    except VoscusApprovalRejectedError:
        return False
    except VoscusConflictError as exc:
        if exc.code == "execution_rejected":
            return False
        raise
    raise AssertionError(f"rejected overwrite of {path} executed")


def generate(server, workflows: int, seed: int) -> tuple[list[TruthWorkflow], Counter]:
    """Drive ``workflows`` workflows through the server, recording ground truth."""
    rng = random.Random(seed)
    kinds: Counter = Counter()
    truth: list[TruthWorkflow] = []
    with VoscusClient(api_key=live_server.AGENT_KEY, base_url=server.base_url,
                      default_project_id=live_server.PROJECT) as client, \
            VoscusOperatorClient(operator_key=live_server.OPERATOR_KEY,
                                 agent_api_key=live_server.AGENT_KEY,
                                 base_url=server.base_url,
                                 default_project_id=live_server.PROJECT) as operator:
        for index in range(workflows):
            session = client.start_session(agent_name="benchmark-agent",
                                           idempotency_key=f"session-{seed}-{index}")
            agent_run = client.start_run(session=session, objective=f"workflow {index}",
                                         idempotency_key=f"run-{seed}-{index}")
            workflow = TruthWorkflow(session.session_id, agent_run.run_id, "")
            all_executed = True
            for step in range(rng.choice((1, 1, 2, 3))):
                kind = rng.choices(KINDS, weights=KIND_WEIGHTS)[0]
                path = f"w{index}_a{step}" + ("" if kind == "mkdir" else ".txt")
                executed = _perform(client, operator, server.workspace, kind, path,
                                    f"action-{seed}-{index}-{step}",
                                    session.session_id, agent_run.run_id)
                all_executed = all_executed and executed
                workflow.actions.append(TruthAction(path, kind))
                kinds[kind] += 1
            status = RunStatus.SUCCEEDED if all_executed else RunStatus.FAILED
            # A failed run must state why (docs/phase2-scope.md); a succeeded
            # run may not carry a failure summary.
            summary = None if all_executed else "a governed action was rejected or blocked"
            client.complete_run(agent_run, status=status, summary=summary,
                                idempotency_key=f"run-done-{seed}-{index}")
            client.complete_session(session, idempotency_key=f"session-done-{seed}-{index}")
            workflow.run_status = status.value
            truth.append(workflow)
    return truth, kinds


def reconstruct(db_path: Path) -> tuple[dict[str, Any], int, bool]:
    """Rebuild Session -> Run -> Action -> Decision -> Approval -> Execution."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        chain = verify_audit_chain(conn)
        sessions: dict[str, dict[str, Any]] = {}
        runs: dict[str, dict[str, Any]] = {}
        actions: dict[str, dict[str, Any]] = {}
        executions: dict[str, dict[str, Any]] = {}
        for row in conn.execute("SELECT * FROM audit_log ORDER BY rowid"):
            event = row["event_type"]
            meta = json.loads(row["metadata_json"] or "{}")
            action_id = row["action_id"]
            if event == "session_started":
                sessions[meta["session_id"]] = {"runs": [], "status": None}
            elif event == "session_completed":
                sessions[meta["session_id"]]["status"] = meta["status"]
            elif event == "run_started":
                runs[meta["run_id"]] = {"session_id": meta["session_id"], "status": None}
                sessions[meta["session_id"]]["runs"].append(meta["run_id"])
            elif event == "run_completed":
                runs[meta["run_id"]]["status"] = meta["status"]
            elif event == "action_recorded":
                actions[action_id] = {
                    "target": meta["action"]["target_resource"], "decision": None,
                    "decision_id": None, "approval": None, "approval_consumed": False,
                    "executions": [], "outcome": None,
                }
            elif event == "decision_recorded":
                actions[action_id]["decision"] = row["decision"]
                actions[action_id]["decision_id"] = row["decision_id"]
            elif event == "escalation_created":
                actions[action_id]["approval"] = {"id": row["escalation_id"],
                                                  "outcome": "pending", "reviewer": None}
            elif event == "escalation_resolved":
                review = json.loads(row["human_review_json"] or "{}")
                approval = actions[action_id]["approval"]
                approval["outcome"] = review.get("decision")
                approval["reviewer"] = row["actor_id"]
            elif event == "approval_authorization_consumed":
                actions[action_id]["approval_consumed"] = True
            elif event in ("execution_recorded", "execution_transitioned"):
                execution = executions.setdefault(row["execution_id"],
                                                  {"action_id": action_id})
                execution["status"] = meta["new_status"]
                if row["execution_id"] not in actions[action_id]["executions"]:
                    actions[action_id]["executions"].append(row["execution_id"])
            elif event in ("guarded_fs_executed", "guarded_fs_blocked"):
                actions[action_id]["outcome"] = event
        # The one relational link: which Run each Action was attached to.
        for row in conn.execute("SELECT action_id, session_id, run_id FROM actions"):
            if row["action_id"] in actions:
                actions[row["action_id"]]["session_id"] = row["session_id"]
                actions[row["action_id"]]["run_id"] = row["run_id"]
    finally:
        conn.close()
    by_run: dict[str, list[dict[str, Any]]] = {}
    for action in actions.values():
        action["execution_status"] = (
            executions[action["executions"][-1]]["status"] if action["executions"] else None)
        by_run.setdefault(action.get("run_id"), []).append(action)
    graph = {"sessions": sessions, "runs": runs, "actions_by_run": by_run}
    return graph, chain.checked_count, chain.valid


def _check(workflow: TruthWorkflow, graph: dict[str, Any]) -> str | None:
    """Return why ``workflow`` was not reconstructed, or None if it was."""
    session = graph["sessions"].get(workflow.session_id)
    if session is None:
        return "session missing"
    if session["runs"] != [workflow.run_id] or session["status"] != "completed":
        return "session runs/status mismatch"
    rebuilt_run = graph["runs"][workflow.run_id]
    if (rebuilt_run["session_id"] != workflow.session_id
            or rebuilt_run["status"] != workflow.run_status):
        return "run linkage/status mismatch"
    rebuilt = {a["target"]: a for a in graph["actions_by_run"].get(workflow.run_id, [])}
    if set(rebuilt) != {a.path for a in workflow.actions}:
        return "action set mismatch"
    for truth in workflow.actions:
        action = rebuilt[truth.path]
        decision, approval, execution, outcome = EXPECTED[truth.kind]
        if action["session_id"] != workflow.session_id:
            return f"{truth.path}: session link mismatch"
        if action["decision"] != decision or not action["decision_id"]:
            return f"{truth.path}: decision {action['decision']} != {decision}"
        got_approval = action["approval"]
        if approval is None and got_approval is not None:
            return f"{truth.path}: unexpected approval"
        if approval is not None and (
                got_approval is None or got_approval["outcome"] != approval
                or got_approval["reviewer"] != live_server.OPERATOR_ID):
            return f"{truth.path}: approval {got_approval} != {approval}"
        if (approval == "approved") != action["approval_consumed"]:
            return f"{truth.path}: approval consumption mismatch"
        if action["execution_status"] != execution or len(action["executions"]) > 1:
            return f"{truth.path}: execution {action['execution_status']} != {execution}"
        if action["outcome"] != outcome:
            return f"{truth.path}: outcome {action['outcome']} != {outcome}"
    return None


def run(workflows: int = 5000, *, seed: int = 20261201,
        root: Path | None = None) -> dict[str, Any]:
    """Generate, reconstruct and compare; returns a summary."""
    server = live_server.start(root)
    try:
        started = time.perf_counter()
        truth, kinds = generate(server, workflows, seed)
        generated_in = time.perf_counter() - started
    finally:
        server.stop()
    started = time.perf_counter()
    graph, audit_events, chain_valid = reconstruct(server.db_path)
    failures = {}
    for workflow in truth:
        reason = _check(workflow, graph)
        if reason is not None:
            failures[workflow.session_id] = reason
    reconstructed_in = time.perf_counter() - started
    total_actions = sum(len(w.actions) for w in truth)
    summary = {
        "workflows": len(truth),
        "actions": total_actions,
        "actions_by_kind": dict(kinds),
        "approvals": kinds["overwrite_approved"] + kinds["overwrite_rejected"],
        "layers": ["session", "run", "action", "decision", "approval", "execution"],
        "audit_events": audit_events,
        "audit_chain_valid": chain_valid,
        "workflows_reconstructed": len(truth) - len(failures),
        "reconstruction_rate": round((len(truth) - len(failures)) / max(len(truth), 1), 4),
        "first_failures": dict(list(failures.items())[:5]),
        "generate_seconds": round(generated_in, 1),
        "reconstruct_seconds": round(reconstructed_in, 2),
    }
    summary["passed"] = chain_valid and not failures
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workflows", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=20261201)
    args = parser.parse_args(argv)
    logging.getLogger("voscus_sdk").setLevel(logging.CRITICAL)
    summary = run(args.workflows, seed=args.seed)
    print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
