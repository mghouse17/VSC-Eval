"""Parameterized execution transition-matrix tests.

Every allowed edge is accepted; every other ordered pair is rejected. This is
the drift guard: changing the matrix without updating the expected set here (or
vice versa) fails immediately.
"""

from __future__ import annotations

import itertools

import pytest

from voscus.domain_model.common import ExecutionTransitionError
from voscus.domain_model.enums import ExecutionStatus as S
from voscus.domain_model.execution_transitions import (
    ALLOWED_EXECUTION_TRANSITIONS,
    is_allowed_transition,
    validate_transition,
)

# The independently-written expected graph (must match the implementation).
EXPECTED = {
    S.PENDING: {S.AUTHORIZED, S.FAILED, S.CANCELLED},
    S.AUTHORIZED: {S.EXECUTING, S.FAILED, S.CANCELLED},
    S.EXECUTING: {S.SUCCEEDED, S.FAILED, S.CANCELLED, S.TIMED_OUT, S.UNKNOWN},
    S.TIMED_OUT: {S.SUCCEEDED, S.FAILED, S.UNKNOWN},
    S.UNKNOWN: {S.SUCCEEDED, S.FAILED},
    S.SUCCEEDED: set(),
    S.FAILED: set(),
    S.CANCELLED: set(),
}

_ALL_PAIRS = list(itertools.product(list(S), list(S)))


def test_matrix_matches_expected_graph():
    assert {k: set(v) for k, v in ALLOWED_EXECUTION_TRANSITIONS.items()} == EXPECTED


def test_matrix_covers_every_status():
    assert set(ALLOWED_EXECUTION_TRANSITIONS) == set(S)


@pytest.mark.parametrize("current,target", _ALL_PAIRS)
def test_every_pair_matches_expected(current, target):
    allowed = target in EXPECTED[current]
    assert is_allowed_transition(current, target) is allowed
    if allowed:
        validate_transition(current, target)  # no raise
    else:
        with pytest.raises(ExecutionTransitionError):
            validate_transition(current, target)


def test_authorized_to_timed_out_is_forbidden():
    # Explicit: timeout uncertainty exists only after execution begins.
    assert not is_allowed_transition(S.AUTHORIZED, S.TIMED_OUT)
    with pytest.raises(ExecutionTransitionError):
        validate_transition(S.AUTHORIZED, S.TIMED_OUT)


@pytest.mark.parametrize("terminal", [S.SUCCEEDED, S.FAILED, S.CANCELLED])
def test_terminal_states_have_no_outgoing_edges(terminal):
    assert ALLOWED_EXECUTION_TRANSITIONS[terminal] == frozenset()
    for target in S:
        with pytest.raises(ExecutionTransitionError):
            validate_transition(terminal, target)


def test_self_transitions_are_forbidden():
    for status in S:
        with pytest.raises(ExecutionTransitionError):
            validate_transition(status, status)


def test_non_status_endpoints_rejected():
    with pytest.raises(ExecutionTransitionError):
        validate_transition("pending", S.AUTHORIZED)  # type: ignore[arg-type]
    with pytest.raises(ExecutionTransitionError):
        validate_transition(S.PENDING, "authorized")  # type: ignore[arg-type]
