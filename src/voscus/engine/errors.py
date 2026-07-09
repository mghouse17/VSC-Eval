"""Shared engine-domain exception classification for Voscus Core.

These are the exception types evaluate_action() (and its callers) may raise
for a KNOWN engine or policy failure, as opposed to an unexpected programming
error. Any caller of evaluate_action() that needs to distinguish "expected
domain failure" from "bug" should catch this tuple, not a bare Exception or
ValueError.

Flask-independent: this module has no dependency on voscus.routes or Flask,
so non-web callers (e.g. the CLI) can import it without pulling in Flask.
"""

from __future__ import annotations

from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.connector_observation import ConnectorObservationError
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.explanation_engine import ExplanationError
from voscus.engine.orchestrator import EvaluationError
from voscus.engine.policy_engine import PolicyValidationError
from voscus.engine.risk_engine import RiskEngineError
from voscus.engine.risk_score import RiskScoreValidationError

# Public error codes remain caller-specific by design — each caller pins its
# own exact code/exit-status in its tests — but the set of exception TYPES
# that count as "a known engine failure" (vs. an unexpected programming
# error) is the same everywhere. ConnectorObservationError is included even
# for callers that always pass observation=None: this is the canonical
# classification, not a per-caller selection.
ENGINE_EVALUATION_ERRORS: tuple[type[Exception], ...] = (
    EvaluationError,
    DecisionEngineError,
    BlastRadiusError,
    RiskEngineError,
    PolicyValidationError,
    ConnectorObservationError,
    ExplanationError,
    RiskScoreValidationError,
)
