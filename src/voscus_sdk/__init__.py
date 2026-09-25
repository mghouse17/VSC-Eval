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
from voscus_sdk.operator_client import VoscusOperatorClient
from voscus_sdk.config import ClientConfig
from voscus_sdk.exceptions import (
    VoscusAPIError,
    VoscusApprovalCancelledError,
    VoscusApprovalError,
    VoscusApprovalAlreadyConsumedError,
    VoscusApprovalNotAuthorizableError,
    VoscusApprovalPendingError,
    VoscusApprovalExpiredError,
    VoscusApprovalRejectedError,
    VoscusApprovalWaitTimeoutError,
    VoscusAuthenticationError,
    VoscusConflictError,
    VoscusConfigError,
    VoscusConnectionError,
    VoscusError,
    VoscusExecutionLeaseError,
    VoscusExecutionAttemptConflictError,
    VoscusExecutionTransitionError,
    VoscusIdempotencyConflictError,
    VoscusInvalidResponseError,
    VoscusNotFoundError,
    VoscusPolicyNotLoadedError,
    VoscusRateLimitError,
    VoscusServerError,
    VoscusServiceUnavailableError,
    VoscusTimeoutError,
    VoscusTransportError,
    VoscusValidationError,
)
from voscus_sdk.identifiers import (
    generate_idempotency_key,
    generate_request_id,
)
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
    ExecutionLease,
    ExecutionResultRequest,
    ExecutionStatus,
)
from voscus_sdk.models.github import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubGatewayResult,
    GitHubOperation,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus_sdk.models.guarded import (
    FilesystemDelete, FilesystemMkdir, FilesystemMove, FilesystemRead,
    FilesystemRename, FilesystemResult, FilesystemWrite, GitCommit, GitPush, GitStage,
    GitResult, ShellResult, ShellRun,
)
from voscus_sdk.models.runs import Run, RunStatus
from voscus_sdk.models.recovery import RecoveryEvidenceObservation, RecoveryOperation
from voscus_sdk.models.sessions import (
    ActiveRun,
    Session,
    SessionListItem,
    SessionStatus,
)

from voscus_sdk.version import __version__

__all__ = [
    "__version__",
    "VoscusClient",
    "VoscusOperatorClient",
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
    "ExecutionLease",
    "ExecutionStatus",
    "ExecutionCreateRequest",
    "ExecutionResultRequest",
    "GitHubOperation",
    "CreatePullRequest",
    "UpdatePullRequest",
    "MergePullRequest",
    "DeleteBranch",
    "UpdateRepositoryContent",
    "TriggerWorkflow",
    "CreateRelease",
    "GitHubGatewayResult",
    "FilesystemRead", "FilesystemWrite", "FilesystemDelete", "FilesystemMkdir",
    "FilesystemRename", "FilesystemMove", "FilesystemResult", "ShellRun",
    "ShellResult", "GitStage", "GitCommit", "GitPush", "GitResult",
    "Session",
    "SessionListItem",
    "ActiveRun",
    "SessionStatus",
    "Run",
    "RunStatus",
    "RecoveryOperation",
    "RecoveryEvidenceObservation",
    # exceptions
    "VoscusError",
    "VoscusConfigError",
    "VoscusTransportError",
    "VoscusConnectionError",
    "VoscusInvalidResponseError",
    "VoscusTimeoutError",
    "VoscusAPIError",
    "VoscusAuthenticationError",
    "VoscusValidationError",
    "VoscusPolicyNotLoadedError",
    "VoscusRateLimitError",
    "VoscusNotFoundError",
    "VoscusConflictError",
    "VoscusIdempotencyConflictError",
    "VoscusExecutionAttemptConflictError",
    "VoscusExecutionTransitionError",
    "VoscusExecutionLeaseError",
    "VoscusServerError",
    "VoscusServiceUnavailableError",
    "VoscusApprovalError",
    "VoscusApprovalPendingError",
    "VoscusApprovalAlreadyConsumedError",
    "VoscusApprovalNotAuthorizableError",
    "VoscusApprovalRejectedError",
    "VoscusApprovalExpiredError",
    "VoscusApprovalCancelledError",
    "VoscusApprovalWaitTimeoutError",
]
