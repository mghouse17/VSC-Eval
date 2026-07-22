"""AuthorizationDisposition mapping tests.

The engine keeps its four-valued outcome (ALLOW/WARN/ESCALATE/BLOCK); the
execution layer consumes only the derived three-valued disposition.
"""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_decision, make_escalate_decision
from voscus.domain_model.enums import AuthorizationDisposition, DecisionOutcome
from voscus.domain_model.relationships import authorization_disposition


@pytest.mark.parametrize(
    "outcome,expected",
    [
        (DecisionOutcome.ALLOW, AuthorizationDisposition.ALLOW),
        (DecisionOutcome.WARN, AuthorizationDisposition.ALLOW),
        (DecisionOutcome.ESCALATE, AuthorizationDisposition.ESCALATE),
        (DecisionOutcome.BLOCK, AuthorizationDisposition.DENY),
    ],
)
def test_disposition_mapping(outcome, expected):
    if outcome == DecisionOutcome.ESCALATE:
        decision = make_escalate_decision()
    elif outcome == DecisionOutcome.WARN:
        decision = make_decision(outcome=outcome, risk_score=0.6, risk_level="medium")
    else:
        decision = make_decision(outcome=outcome)
    assert authorization_disposition(decision) is expected


def test_every_outcome_maps_to_a_disposition():
    # No engine outcome is left without a disposition (closed, total mapping).
    for outcome in DecisionOutcome:
        kwargs = {"outcome": outcome}
        if outcome in (DecisionOutcome.WARN,):
            kwargs.update(risk_score=0.6, risk_level="medium")
        if outcome == DecisionOutcome.ESCALATE:
            kwargs.update(requires_approval=True)
        decision = make_decision(**kwargs)
        assert isinstance(authorization_disposition(decision), AuthorizationDisposition)


def test_warn_maps_to_allow_but_stays_a_distinct_engine_outcome():
    # WARN executes automatically (disposition ALLOW) yet remains a separate,
    # immutable engine outcome on the Decision — its warnings are not discarded.
    decision = make_decision(outcome=DecisionOutcome.WARN, risk_score=0.6, risk_level="medium")
    assert authorization_disposition(decision) is AuthorizationDisposition.ALLOW
    assert decision.outcome is DecisionOutcome.WARN
