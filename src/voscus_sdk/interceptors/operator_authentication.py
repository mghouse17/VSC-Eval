"""Authentication for named operator and dual-authenticated recovery APIs."""

from __future__ import annotations

from voscus_sdk.interceptors.base import BaseInterceptor, RequestContext

__all__ = ["OperatorAuthenticationInterceptor"]


class OperatorAuthenticationInterceptor(BaseInterceptor):
    """Attach operator provenance and, when supplied, the owning agent identity."""

    __slots__ = ("_operator_key", "_agent_api_key")

    def __init__(self, operator_key: str, agent_api_key: str | None = None) -> None:
        self._operator_key = operator_key
        self._agent_api_key = agent_api_key

    def before_request(self, ctx: RequestContext) -> None:
        ctx.headers["X-Voscus-Admin-Key"] = self._operator_key
        if self._agent_api_key is not None:
            ctx.headers["Authorization"] = f"Bearer {self._agent_api_key}"

    def __repr__(self) -> str:
        return "OperatorAuthenticationInterceptor(operator_key=***, agent_api_key=***)"
