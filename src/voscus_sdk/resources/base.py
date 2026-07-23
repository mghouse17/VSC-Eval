"""Shared base for resource classes.

Every resource is constructed with the transport and config, and builds a
:class:`~voscus_sdk.models.common.ResponseMeta` from a
:class:`~voscus_sdk.transport.http.TransportResponse` the same way, so response
metadata is consistent across resources.
"""

from __future__ import annotations

from voscus_sdk.config import ClientConfig
from voscus_sdk.models.common import ResponseMeta
from voscus_sdk.transport.http import HttpTransport, TransportResponse

__all__ = ["Resource"]


class Resource:
    """Base class holding the transport + config shared by all resources."""

    __slots__ = ("_transport", "_config")

    def __init__(self, transport: HttpTransport, config: ClientConfig) -> None:
        self._transport = transport
        self._config = config

    @staticmethod
    def _meta(response: TransportResponse) -> ResponseMeta:
        raw = response.body if isinstance(response.body, dict) else {}
        return ResponseMeta(
            request_id=response.request_id,
            idempotency_key=response.idempotency_key,
            status_code=response.status_code,
            raw=raw,
        )
