"""The public entry point: :class:`VoscusClient`.

Constructs the immutable :class:`~voscus_sdk.config.ClientConfig` and the
:class:`~voscus_sdk.transport.http.HttpTransport`, and exposes the three resource
namespaces (``decisions``, ``approvals``, ``executions``). The client is a
context manager that closes the underlying httpx client on exit; its ``__repr__``
never renders the API key.
"""

from __future__ import annotations

from typing import Any, Sequence

import httpx

from voscus_sdk.config import ClientConfig
from voscus_sdk.interceptors.base import Interceptor
from voscus_sdk.logging import logger
from voscus_sdk.resources.approvals import Approvals
from voscus_sdk.resources.decisions import Decisions
from voscus_sdk.resources.executions import Executions
from voscus_sdk.transport.http import HttpTransport

__all__ = ["VoscusClient"]


class VoscusClient:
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

    @property
    def config(self) -> ClientConfig:
        """The immutable client configuration (api_key never rendered)."""
        return self._config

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
