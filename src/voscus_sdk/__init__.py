"""voscus_sdk — the typed, synchronous Python client for the Voscus HTTP API.

Public import surface::

    from voscus_sdk import VoscusClient

The client keeps all business logic server-side: it never evaluates policy,
computes risk, or decides execution state locally. See ``README.md`` for the
resource/endpoint support matrix (``decisions`` is live; ``approvals`` and
``executions`` are client-complete but await their server routes).
"""

from __future__ import annotations

from voscus_sdk.client import VoscusClient
from voscus_sdk.config import ClientConfig
from voscus_sdk.exceptions import (
    VoscusAPIError,
    VoscusAuthenticationError,
    VoscusConflictError,
    VoscusConfigError,
    VoscusConnectionError,
    VoscusError,
    VoscusExecutionTransitionError,
    VoscusIdempotencyConflictError,
    VoscusNotFoundError,
    VoscusPolicyNotLoadedError,
    VoscusRateLimitError,
    VoscusServerError,
    VoscusServiceUnavailableError,
    VoscusTimeoutError,
    VoscusTransportError,
    VoscusValidationError,
)
from voscus_sdk.identifiers import generate_idempotency_key, generate_request_id
from voscus_sdk.models.approvals import Approval, ApprovalStatus
from voscus_sdk.models.common import ResponseMeta
from voscus_sdk.models.decisions import (
    BlastRadius,
    DecisionOutcome,
    EvaluationResponse,
    RiskScores,
)
from voscus_sdk.models.executions import (
    Execution,
    ExecutionCreateRequest,
    ExecutionResultRequest,
    ExecutionStatus,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "VoscusClient",
    "ClientConfig",
    # identifiers
    "generate_request_id",
    "generate_idempotency_key",
    # models
    "ResponseMeta",
    "DecisionOutcome",
    "EvaluationResponse",
    "RiskScores",
    "BlastRadius",
    "Approval",
    "ApprovalStatus",
    "Execution",
    "ExecutionStatus",
    "ExecutionCreateRequest",
    "ExecutionResultRequest",
    # exceptions
    "VoscusError",
    "VoscusConfigError",
    "VoscusTransportError",
    "VoscusConnectionError",
    "VoscusTimeoutError",
    "VoscusAPIError",
    "VoscusAuthenticationError",
    "VoscusValidationError",
    "VoscusPolicyNotLoadedError",
    "VoscusRateLimitError",
    "VoscusNotFoundError",
    "VoscusConflictError",
    "VoscusIdempotencyConflictError",
    "VoscusExecutionTransitionError",
    "VoscusServerError",
    "VoscusServiceUnavailableError",
]
