"""Interceptor that attaches the Bearer Authorization header to every attempt."""

from __future__ import annotations

from voscus_sdk.interceptors.base import BaseInterceptor, RequestContext
from voscus_sdk.transport.authentication import BearerAuth

__all__ = ["AuthenticationInterceptor"]


class AuthenticationInterceptor(BaseInterceptor):
    """Adds ``Authorization: Bearer <key>`` before each request.

    Holds a :class:`BearerAuth`, so the key is never exposed via this
    interceptor's repr either.
    """

    __slots__ = ("_auth",)

    def __init__(self, api_key: str) -> None:
        self._auth = BearerAuth(api_key)

    def before_request(self, ctx: RequestContext) -> None:
        self._auth.apply(ctx.headers)

    def __repr__(self) -> str:
        return "AuthenticationInterceptor(auth=BearerAuth(api_key=***))"
