"""Golden integration tests: real staged diffs through guarded_git into a decision."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.agent_runtime import AgentRuntime, ExecutionBlockedError
from voscus.config import Config
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.guarded_git import normalizer
from voscus.guarded_git.models import GitCommitRequest
from tests.guarded_git_support import (
    ACTOR,
    CONTEXT,
    GIT_AVAILABLE,
    git,
    make_connector,
    make_repo,
    make_runtime,
    new_conn,
    stage,
)

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")

# AWS's documented example key: matches AKIA[0-9A-Z]{16} and cannot authenticate.
_FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"
_GIT_POLICY = load_policy_file("policies/git.yaml")


def _decide(connector, request):
    """Return (assessment, action, connector_observation, evaluation)."""
    assessment = connector.assess(request, ACTOR)
    action, observation = normalizer.build_action_and_observation(assessment)
    evaluation = evaluate_action(action=action, policy_set=_GIT_POLICY,
                                 observation=observation, facts_source=CONNECTOR_OBSERVED)
    return assessment, action, observation, evaluation


def _decision(connector, request) -> str:
    return _decide(connector, request)[3].decision_result.decision.value


# --- 1. planted credential BLOCKs before execution (real content → decision) --

def test_planted_credential_blocks_and_never_executes(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "config.py", f'AWS_ACCESS_KEY = "{_FAKE_AWS}"\n')
    conn = new_conn(tmp_path)
    runtime, _db, _ex = make_runtime(conn)
    head_before = git(work, "rev-parse", "HEAD").strip()

    with pytest.raises(ExecutionBlockedError) as excinfo:
        runtime.execute(
            make_connector(work), GitCommitRequest(message="add config"), CONTEXT,
            operation_key="observer-git-commit",
        )

    # never executed: HEAD unchanged, no execution row; the decision WAS persisted.
    assert git(work, "rev-parse", "HEAD").strip() == head_before
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1
    assert excinfo.value.decision == "BLOCK"
    # the credential value never appears in audit metadata or the exception.
    conn.commit()
    blob = "\n".join(
        r[0] or "" for r in conn.execute("SELECT metadata_json FROM audit_log").fetchall()
    )
    assert _FAKE_AWS not in blob
    assert _FAKE_AWS not in str(excinfo.value)


def test_planted_credential_sets_connector_observed_facts(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "c.py", f'k = "{_FAKE_AWS}"\n')
    assessment, action, observation, _ev = _decide(
        make_connector(work), GitCommitRequest(message="x"))
    assert action.payload["observed"]["secret_detected"] is True
    assert observation.secrets_detected is True             # engine ESCALATE floor
    assert assessment.commit.observer.facts_source == "connector_observed"
    assert _FAKE_AWS not in str(action.payload)              # value never in payload


# --- 2. CI workflow → ESCALATE  3. benign → ALLOW  4. large deletion → WARN ----

def test_ci_workflow_modification_escalates(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    (work / ".github" / "workflows").mkdir(parents=True)
    stage(work, ".github/workflows/deploy.yml", "name: deploy\non: push\n")
    _a, action, _obs, _ev = _decide(make_connector(work), GitCommitRequest(message="ci"))
    assert action.payload["observed"]["sensitive_path_touched"] is True
    assert _decision(make_connector(work), GitCommitRequest(message="ci")) == "ESCALATE"


def test_benign_edit_allows(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "util.py", "def add(a, b):\n    return a + b\n")
    assert _decision(make_connector(work), GitCommitRequest(message="util")) == "ALLOW"


def test_large_deletion_warns(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    (work / "big.txt").write_text("\n".join(f"line {i}" for i in range(300)) + "\n")
    git(work, "add", "big.txt")
    git(work, "commit", "-q", "-m", "seed big")
    (work / "big.txt").write_text("one line\n")
    git(work, "add", "big.txt")
    _a, action, _obs, _ev = _decide(make_connector(work), GitCommitRequest(message="trim"))
    assert action.payload["observed"]["large_deletion"] is True
    assert _decision(make_connector(work), GitCommitRequest(message="trim")) == "WARN"


# --- 5. bounded scan → scan_truncated (fail closed, not treated as safe) -------

def test_bounded_scan_truncates_and_escalates(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(Config, "VOSCUS_OBSERVER_MAX_DIFF_LINES", 1, raising=False)
    work, _bare = make_repo(tmp_path)
    stage(work, "multi.py", "a = 1\nb = 2\nc = 3\nd = 4\n")
    _a, action, observation, _ev = _decide(make_connector(work), GitCommitRequest(message="m"))
    assert action.payload["observed"]["scan_truncated"] is True
    assert observation.files_changed_complete is False       # never treated as fully safe
    assert _decision(make_connector(work), GitCommitRequest(message="m")) == "ESCALATE"


# --- 6. agent spoofing: connector-observed wins over declared metadata ---------

def test_agent_spoofed_metadata_cannot_override_observed(tmp_path: Path):
    from dataclasses import replace  # noqa: PLC0415
    work, _bare = make_repo(tmp_path)
    stage(work, "c.py", f'k = "{_FAKE_AWS}"\n')
    _a, action, observation, _ev = _decide(make_connector(work), GitCommitRequest(message="x"))
    # forge a payload where the agent CLAIMS no secret in payload.requested, while the
    # trusted payload.observed (from the real diff scan) still reports the secret.
    spoofed_payload = dict(action.payload)
    spoofed_payload["requested"] = {**action.payload["requested"], "secret_detected": False}
    forged = replace(action, payload=spoofed_payload)
    evaluation = evaluate_action(action=forged, policy_set=_GIT_POLICY,
                                 observation=observation, facts_source=CONNECTOR_OBSERVED)
    assert forged.payload["observed"]["secret_detected"] is True   # trusted fact intact
    assert evaluation.decision_result.decision.value == "BLOCK"     # observed wins
