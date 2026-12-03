"""The public entry point: :class:`VoscusClient`.

Constructs the immutable :class:`~voscus_sdk.config.ClientConfig` and the
:class:`~voscus_sdk.transport.http.HttpTransport`, and exposes the resource
namespaces (``sessions``, ``runs``, ``decisions``, ``approvals``, ``executions``,
and ``github``) together with thin top-level workflow wrappers. The client
is a context manager that closes the underlying httpx client on exit; its
``__repr__`` never renders the API key.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

import httpx

from voscus_sdk.config import ClientConfig
from voscus_sdk.interceptors.base import Interceptor
from voscus_sdk.logging import logger
from voscus_sdk.models.approvals import Approval
from voscus_sdk.models.decisions import EvaluationResponse
from voscus_sdk.models.executions import Execution, ExecutionLease, ExecutionStatus
from voscus_sdk.models.runs import Run, RunStatus
from voscus_sdk.models.sessions import Session, SessionStatus
from voscus_sdk.resources.approvals import Approvals
from voscus_sdk.resources.decisions import Decisions
from voscus_sdk.resources.executions import Executions
from voscus_sdk.resources.github import GitHubOperations
from voscus_sdk.resources.guarded import FilesystemOperations, GitOperations, ShellOperations
from voscus_sdk.resources.runs import RunsResource
from voscus_sdk.resources.sessions import SessionsResource
from voscus_sdk.transport.http import HttpTransport

__all__ = ["VoscusClient"]


class VoscusClient:  # pylint: disable=too-many-instance-attributes
    """Synchronous, typed client for the Voscus HTTP API.

    Example::

        from voscus_sdk import VoscusClient

        with VoscusClient(api_key="...", base_url="https://voscus.example") as client:
            result = client.decisions.evaluate({"action": ...})
            print(result.decision)

    The ``api_key`` is held only inside the config/transport and is never
    rendered by ``repr`` or logged.
    """

    def __init__(  # pylint: disable=too-many-arguments
        self,
        *,
        api_key: str,
        base_url: str,
        timeout: float = 30.0,
        max_retries: int = 2,
        default_project_key: str | None = None,
        default_project_id: str | None = None,
        log_payloads: bool = False,
        base_delay: float = 0.25,
        max_delay: float = 4.0,
        transport: httpx.BaseTransport | None = None,
        interceptors: Sequence[Interceptor] | None = None,
    ) -> None:
        self._config = ClientConfig(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            default_project_key=default_project_key,
            default_project_id=default_project_id,
            log_payloads=log_payloads,
            base_delay=base_delay,
            max_delay=max_delay,
        )
        # Informational only — never logs the key or its value.
        if not self._config.has_recognized_key_prefix():
            logger.debug(
                "voscus_sdk.client_init",
                extra={"note": "api_key has no recognized vsk_ prefix (accepted in v0.1)"},
            )
        # ``transport`` lets tests inject httpx.MockTransport; ``interceptors``
        # lets tests substitute the pipeline. Both are optional seams.
        self._transport = HttpTransport(
            self._config, transport=transport, interceptors=interceptors
        )
        self.decisions = Decisions(self._transport, self._config)
        self.approvals = Approvals(self._transport, self._config)
        self.executions = Executions(self._transport, self._config)
        self.github = GitHubOperations(self._transport, self._config)
        self.filesystem = FilesystemOperations(self._transport, self._config)
        self.shell = ShellOperations(self._transport, self._config)
        self.git = GitOperations(self._transport, self._config)
        self.sessions = SessionsResource(self._transport, self._config)
        self.runs = RunsResource(self._transport, self._config)

    @property
    def config(self) -> ClientConfig:
        """The immutable client configuration (api_key never rendered)."""
        return self._config

    # ------------------------------------------------------------------
    # High-level workflow wrappers.
    # Each is a THIN convenience forwarder to the canonical resource method —
    # no validation, dispatch, polling, or state logic lives here.
    # ------------------------------------------------------------------

    def start_session(  # pylint: disable=too-many-arguments
        self, *, agent_name: str, metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        project_key: str | None = None, project_id: str | None = None,
    ) -> Session:
        """Delegate to the live persisted :meth:`sessions.start` route."""
        return self.sessions.start(
            agent_name=agent_name, metadata=metadata,
            idempotency_key=idempotency_key,
            project_key=project_key, project_id=project_id,
        )

    def complete_session(  # pylint: disable=too-many-arguments
        self, session: Session, *, status: SessionStatus = SessionStatus.COMPLETED,
        summary: str | None = None,
        idempotency_key: str | None = None,
        project_key: str | None = None, project_id: str | None = None,
    ) -> Session:
        """Delegate to :meth:`sessions.complete`."""
        return self.sessions.complete(
            session, status=status, summary=summary, idempotency_key=idempotency_key,
            project_key=project_key, project_id=project_id,
        )

    def cancel_session(  # pylint: disable=too-many-arguments
        self, session: Session, *, summary: str,
        idempotency_key: str | None = None,
        project_key: str | None = None, project_id: str | None = None,
    ) -> Session:
        """Delegate to :meth:`sessions.cancel` — requires a server serving it."""
        return self.sessions.cancel(
            session, summary=summary, idempotency_key=idempotency_key,
            project_key=project_key, project_id=project_id,
        )

    def start_run(  # pylint: disable=too-many-arguments
        self, *, session: Session, objective: str,
        metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        project_key: str | None = None, project_id: str | None = None,
    ) -> Run:
        """Delegate to the live persisted :meth:`runs.start` route."""
        return self.runs.start(
            session=session, objective=objective, metadata=metadata,
            idempotency_key=idempotency_key,
            project_key=project_key, project_id=project_id,
        )

    def complete_run(  # pylint: disable=too-many-arguments
        self, run: Run, *, status: RunStatus, summary: str | None = None,
        idempotency_key: str | None = None,
        project_key: str | None = None, project_id: str | None = None,
    ) -> Run:
        """Delegate to :meth:`runs.complete`."""
        return self.runs.complete(
            run, status=status, summary=summary,
            idempotency_key=idempotency_key,
            project_key=project_key, project_id=project_id,
        )

    def request_decision(  # pylint: disable=too-many-arguments
        self,
        action: Mapping[str, Any],
        *,
        session_id: str | None = None,
        run_id: str | None = None,
        idempotency_key: str,
        project_key: str | None = None,
        project_id: str | None = None,
    ) -> EvaluationResponse:
        """Delegate to :meth:`decisions.request` (live ``POST /decisions``)."""
        return self.decisions.request(
            action, session_id=session_id, run_id=run_id,
            idempotency_key=idempotency_key,
            project_key=project_key, project_id=project_id,
        )

    def wait_for_approval(
        self, approval_id: str, *, timeout: float = 300.0, poll_interval: float = 2.0
    ) -> Approval:
        """Delegate to :meth:`approvals.wait` (bounded poll; pending route)."""
        return self.approvals.wait(
            approval_id, timeout=timeout, poll_interval=poll_interval
        )

    def report_execution_started(  # pylint: disable=too-many-arguments
        self,
        *,
        action_id: str,
        decision_id: str,
        executor_type: str,
        executor_id: str,
        approval_id: str | None = None,
        external_execution_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        idempotency_key: str,
    ) -> Execution:
        """Delegate to the live leased :meth:`executions.report_started` flow."""
        return self.executions.report_started(
            action_id=action_id,
            decision_id=decision_id,
            executor_type=executor_type,
            executor_id=executor_id,
            approval_id=approval_id,
            external_execution_id=external_execution_id,
            metadata=metadata,
            idempotency_key=idempotency_key,
        )

    def report_execution_result(  # pylint: disable=too-many-arguments
        self,
        execution_id: str,
        *,
        lease: ExecutionLease,
        status: ExecutionStatus,
        result_summary: str | None = None,
        result_reference: str | None = None,
        failure_code: str | None = None,
        failure_summary: str | None = None,
        cancellation_reason: str | None = None,
        evidence: Mapping[str, Any] | None = None,
        result_metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Delegate to fenced :meth:`executions.report_result`."""
        return self.executions.report_result(
            execution_id,
            lease=lease,
            status=status,
            result_summary=result_summary,
            result_reference=result_reference,
            failure_code=failure_code,
            failure_summary=failure_summary,
            cancellation_reason=cancellation_reason,
            evidence=evidence,
            result_metadata=result_metadata,
            idempotency_key=idempotency_key,
        )

    def close(self) -> None:
        """Close the underlying HTTP connection pool."""
        self._transport.close()

    def __enter__(self) -> "VoscusClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"VoscusClient(base_url={self._config.base_url!r}, "
            f"timeout={self._config.timeout!r}, max_retries={self._config.max_retries!r})"
        )

    # Guard against accidental attribute-based key disclosure in debuggers/logs.
    def __getstate__(self) -> dict[str, Any]:  # pragma: no cover - defensive
        raise TypeError("VoscusClient is not serializable (holds a live HTTP client)")
