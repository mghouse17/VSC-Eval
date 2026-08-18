"""The retry-safety verifier: the repository assertion and its adversarial proof.

Gate 2.6. A guard that only ever passes proves nothing, so the same verifier that
clears the real source tree is driven over synthetic graphs that must fail — each
for its stated reason, with the full root-to-sink path.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from scripts import retry_call_graph as verifier
from tests.retry_graph_fixtures import ACCEPTED, REJECTED

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# The repository itself
# ---------------------------------------------------------------------------


def test_repository_retry_graph_is_database_only():
    """Nothing reachable from a retry root can produce an external effect."""
    offenders = verifier.verify_repository(ROOT)
    assert offenders == [], "\n".join(offenders)


def test_exactly_one_retry_loop_is_discovered_and_registered():
    """Discovery is by reverse graph; the registry only cross-checks it."""
    index = verifier.build_index(ROOT)
    roots = verifier.discover_roots(index)
    assert len(roots) == 1
    operation, attempt = roots[0]
    assert (operation.module, operation.qualname) == verifier.RETRY_OPERATIONS[0]
    assert attempt.qualname == "_approval_claim_attempt"


def test_registry_disagreement_fails_closed():
    """A retry operation that is not declared must fail, and vice versa."""
    index = verifier.build_index(ROOT)
    offenders = verifier.verify(
        index, operations=(("voscus.retry_safe._loop", "gone_away"),)
    )
    assert any("no longer exists" in item for item in offenders), offenders
    assert any("undeclared retry operation" in item for item in offenders), offenders


def test_busy_markers_and_operational_error_are_confined_to_the_loop():
    """A hand-written retry loop elsewhere cannot escape review."""
    index = verifier.build_index(ROOT)
    assert verifier.find_loop_violations(index) == []
    # Pretend the canonical module is somewhere else: the real one then reads as
    # an unreviewed loop, proving the rule is actually evaluated.
    offenders = verifier.find_loop_violations(index, loop_module="voscus.db.txn")
    assert any("busy marker" in item for item in offenders), offenders
    assert any("OperationalError" in item for item in offenders), offenders


def test_broad_handlers_inside_loops_are_classified_not_ignored():
    """Every broad handler nested in a loop is reviewed, or the check fails."""
    index = verifier.build_index(ROOT)
    assert set(verifier.NON_RETRY_HANDLERS) == {
        ("voscus.reconcile", 230),
        ("voscus.reconcile", 283),
        ("voscus.reconcile", 323),
        # Iterates DISTINCT outage surfaces, one attempt each; it advances to
        # the next case rather than re-running the one that failed.
        ("scripts.control_plane_outage_probe", 224),
    }
    assert all(verifier.NON_RETRY_HANDLERS.values()), "each needs a justification"
    offenders = verifier.find_loop_violations(index, classified={})
    assert len(offenders) == 4, offenders
    assert all("unclassified" in item for item in offenders), offenders


def test_retry_loop_is_referenced_only_inside_the_retry_safe_package():
    """No module under src/ or scripts/ may drive the loop itself."""
    index = verifier.build_index(ROOT)
    offenders = [
        f"{dotted}:{node.lineno}"
        for dotted, module in index.items()
        if not dotted.startswith("voscus.retry_safe")
        for node in ast.walk(module.tree)
        if isinstance(node, ast.Name) and node.id in {"_sleep", "_backoff_delay_seconds"}
    ]
    assert offenders == [], offenders


def test_exported_surface_is_callables_only():
    """__all__ must not let a value type masquerade as a retry root."""
    index = verifier.build_index(ROOT)
    package = index["voscus.retry_safe"]
    exported = {
        element.value
        for node in ast.walk(package.tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in node.targets
        )
        for element in getattr(node.value, "elts", [])
    }
    assert exported == {"claim_execution", "claim_execution_with_approval"}


# ---------------------------------------------------------------------------
# Adversarial graphs
# ---------------------------------------------------------------------------


def _index_with_fixture(tmp_path: Path, name: str, source: str):
    """Real repository index plus one synthetic retry-loop module."""
    path = tmp_path / f"{name}.py"
    path.write_text(source, encoding="utf-8")
    index = verifier.build_index(ROOT)
    module = verifier._index_module(path, tmp_path)  # pylint: disable=protected-access
    index[module.dotted] = module
    return index, module.dotted


def _verify_fixture(tmp_path: Path, name: str, source: str) -> list[str]:
    index, dotted = _index_with_fixture(tmp_path, name, source)
    return verifier.verify(
        index,
        loop_module=dotted,
        safe_modules=verifier.RETRY_SAFE_MODULES | {dotted},
        operations=None,
        # The fixture is the loop under test; the production loop would
        # otherwise read as a second, unreviewed one.
        exempt=frozenset({verifier.LOOP_MODULE}),
    )


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_safe_retry_graphs_are_accepted(tmp_path, name):
    """A guard that rejected everything would be equally useless."""
    offenders = _verify_fixture(tmp_path, name, ACCEPTED[name])
    assert offenders == [], "\n".join(offenders)


@pytest.mark.parametrize("name", sorted(REJECTED))
def test_unsafe_retry_graphs_are_rejected_for_the_stated_reason(tmp_path, name):
    """Each rejection must fail for its own reason, not incidentally."""
    source, expected = REJECTED[name]
    offenders = _verify_fixture(tmp_path, name, source)
    assert offenders, f"{name} was accepted"
    assert any(expected in item for item in offenders), (
        f"{name} failed, but not for {expected!r}:\n" + "\n".join(offenders)
    )


def test_rejection_reports_the_full_path_from_root_to_sink(tmp_path):
    """A reviewer needs the route, not just the verdict."""
    source, _ = REJECTED["recursive_path_reaching_a_sink"]
    offenders = _verify_fixture(tmp_path, "path_report", source)
    sink = next(item for item in offenders if "FORBIDDEN" in item)
    assert "path_report.loop" in sink
    assert "path_report.attempt" in sink
    assert "path_report._descend" in sink
    assert "ProcessController.run" in sink
    assert sink.index("path_report.loop") < sink.index("path_report.attempt")


def test_cycles_terminate_without_truncating_the_walk(tmp_path):
    """Recursion must neither hang nor silently stop analysing."""
    offenders = _verify_fixture(
        tmp_path, "cycle_safe", ACCEPTED["recursive_safe_helpers"]
    )
    assert offenders == []
    source, _ = REJECTED["recursive_path_reaching_a_sink"]
    assert _verify_fixture(tmp_path, "cycle_unsafe", source)
