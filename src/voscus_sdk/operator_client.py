"""Separate typed client for named-operator authority."""

from __future__ import annotations

from typing import Sequence

import httpx

from voscus_sdk.config import ClientConfig
from voscus_sdk.interceptors.base import Interceptor
from voscus_sdk.interceptors.idempotency import IdempotencyInterceptor
from voscus_sdk.interceptors.logging import StructuredLoggingInterceptor
from voscus_sdk.interceptors.operator_authentication import OperatorAuthenticationInterceptor
from voscus_sdk.interceptors.request_id import RequestIdInterceptor
from voscus_sdk.resources.approvals import Approvals
from voscus_sdk.resources.projects import ProjectsResource
from voscus_sdk.resources.recovery import RecoveryOperations
from voscus_sdk.transport.http import HttpTransport

__all__ = ["VoscusOperatorClient"]


class VoscusOperatorClient:
    """Operator-only client; never compose it into an untrusted agent process."""

    def __init__(  # pylint: disable=too-many-arguments
        self, *, operator_key: str, base_url: str, agent_api_key: str | None = None,
        timeout: float = 30.0, max_retries: int = 2,
        default_project_key: str | None = None,
        default_project_id: str | None = None, log_payloads: bool = False,
        base_delay: float = 0.25, max_delay: float = 4.0,
        transport: httpx.BaseTransport | None = None,
        interceptors: Sequence[Interceptor] | None = None,
    ) -> None:
        config = ClientConfig(
            api_key=operator_key, base_url=base_url, timeout=timeout,
            max_retries=max_retries,
            default_project_key=default_project_key,
            default_project_id=default_project_id,
            log_payloads=log_payloads, base_delay=base_delay, max_delay=max_delay,
        )
        pipeline = list(interceptors) if interceptors is not None else [
            OperatorAuthenticationInterceptor(operator_key, agent_api_key),
            RequestIdInterceptor(), IdempotencyInterceptor(),
            StructuredLoggingInterceptor(log_payloads=log_payloads),
        ]
        self._transport = HttpTransport(config, transport=transport, interceptors=pipeline)
        self.approvals = Approvals(self._transport, config)
        self.recovery = RecoveryOperations(self._transport, config)
        # Project provisioning is operator-only; there is no agent-client twin.
        self.projects = ProjectsResource(self._transport, config)

    def close(self) -> None:
        self._transport.close()

    def __enter__(self) -> "VoscusOperatorClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return "VoscusOperatorClient(credentials=***)"
