"""Small-scale runs of the published benchmarks, plus proof their checks bite.

The full-size runs (README "Benchmarks") take about a minute each and are run
by hand. These keep the harnesses working in CI and prove each verifier fails
when the property it reports is actually violated.
"""

from __future__ import annotations

import copy
import logging

import pytest

from benchmarks import provenance_reconstruction, replay_harness
from benchmarks.provenance_reconstruction import TruthAction, TruthWorkflow

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _quiet_sdk():
    logger = logging.getLogger("voscus_sdk")
    previous = logger.level
    logger.setLevel(logging.CRITICAL)
    yield
    logger.setLevel(previous)


def test_replay_harness_small_run_executes_every_action_exactly_once(tmp_path):
    summary = replay_harness.run(12, sequential_replays=1, concurrent_replays=3,
                                 root=tmp_path)
    assert summary["passed"], summary["failures"]
    assert summary["executor_dispatches"] == summary["logical_actions"] == 12
    assert summary["actions_run_more_than_once"] == 0
    assert sum(summary["injected"].values()) > 0
    assert summary["injected"]["lost_response"] > 0


def test_replay_verifier_reports_an_action_that_ran_twice(tmp_path):
    """Undo the harness's idempotency guarantee by hand and the check must fail."""
    original = replay_harness.DispatchCounter.install

    def double_counting_install(counter):
        undo = original(counter)
        executor = replay_harness.FilesystemExecutor
        patched = executor._do_write  # pylint: disable=protected-access

        def ran_twice(self, request, *args, **kwargs):
            with counter.lock:
                counter.counts[request.path] += 1
            return patched(self, request, *args, **kwargs)
        executor._do_write = ran_twice  # pylint: disable=protected-access
        return undo

    replay_harness.DispatchCounter.install = double_counting_install
    try:
        summary = replay_harness.run(4, sequential_replays=0, concurrent_replays=0,
                                     fault_weights=(1, 0, 0, 0), root=tmp_path)
    finally:
        replay_harness.DispatchCounter.install = original
    assert not summary["passed"]
    assert summary["actions_run_more_than_once"] == 3  # 3 writes; the 4th is a mkdir


def test_provenance_small_run_reconstructs_every_workflow(tmp_path):
    summary = provenance_reconstruction.run(25, root=tmp_path)
    assert summary["passed"], summary["first_failures"]
    assert summary["workflows_reconstructed"] == 25
    assert summary["audit_chain_valid"]


def test_provenance_checker_rejects_a_workflow_that_does_not_match(tmp_path):
    """Every layer of the comparison must be able to fail."""
    server_summary_truth: list[TruthWorkflow] = []

    original_generate = provenance_reconstruction.generate

    def capture(server, workflows, seed):
        truth, kinds = original_generate(server, workflows, seed)
        server_summary_truth.extend(truth)
        return truth, kinds

    provenance_reconstruction.generate = capture
    try:
        provenance_reconstruction.run(20, root=tmp_path)
    finally:
        provenance_reconstruction.generate = original_generate
    graph, _events, valid = provenance_reconstruction.reconstruct(tmp_path / "voscus.db")
    assert valid
    check = provenance_reconstruction._check  # pylint: disable=protected-access
    assert all(check(w, graph) is None for w in server_summary_truth)

    workflow = next(w for w in server_summary_truth
                    if any(a.kind == "overwrite_approved" for a in w.actions))
    mutations = {
        "wrong run": lambda w: setattr(w, "run_id", "not-a-run"),
        "wrong run status": lambda w: setattr(
            w, "run_status", "failed" if w.run_status == "succeeded" else "succeeded"),
        "missing action": lambda w: w.actions.pop(),
        "extra action": lambda w: w.actions.append(TruthAction("never.txt", "write")),
        "approval flipped": lambda w: setattr(
            next(a for a in w.actions if a.kind == "overwrite_approved"),
            "kind", "overwrite_rejected"),
    }
    for name, mutate in mutations.items():
        altered = copy.deepcopy(workflow)
        mutate(altered)
        assert check(altered, graph) is not None, name
