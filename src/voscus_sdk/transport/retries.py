"""Retry policy: which failures are retryable, and how long to back off.

Retryable failures are transient: connection errors, timeouts, and HTTP
408/429/502/503/504. Validation, authentication, idempotency-conflict, and
execution-transition failures are **never** retried — retrying them cannot
succeed and would only amplify a client error. Mutating requests (POST/PATCH)
are retried only when an idempotency key is present, so a retry can never create
a duplicate side effect; GET is always eligible.
"""

from __future__ import annotations

import email.utils
import random
from dataclasses import dataclass
from datetime import UTC, datetime

__all__ = [
    "RETRYABLE_STATUS_CODES",
    "MUTATING_METHODS",
    "parse_retry_after",
    "RetryPolicy",
    "RetryDecision",
]

# Transient HTTP statuses worth retrying.
RETRYABLE_STATUS_CODES = frozenset({408, 429, 502, 503, 504})

# Methods that can create/alter server state — retried only with idempotency.
MUTATING_METHODS = frozenset({"POST", "PATCH", "PUT", "DELETE"})


def parse_retry_after(value: str | None) -> float | None:
    """Parse a ``Retry-After`` header into seconds.

    Accepts either an integer number of seconds or an HTTP-date. Returns ``None``
    for a missing/unparseable value. Negative results are clamped to 0.
    """
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    # delta-seconds form
    try:
        seconds = float(value)
        return max(0.0, seconds)
    except ValueError:
        pass
    # HTTP-date form
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    delta = (parsed - datetime.now(UTC)).total_seconds()
    return max(0.0, delta)


@dataclass(frozen=True)
class RetryDecision:
    """Whether to retry, and the delay before the next attempt."""

    retry: bool
    delay: float = 0.0
    reason: str | None = None


class RetryPolicy:
    """Encapsulates retry eligibility and exponential backoff with jitter."""

    __slots__ = ("max_retries", "base_delay", "max_delay", "_rng")

    def __init__(
        self,
        *,
        max_retries: int,
        base_delay: float,
        max_delay: float,
        rng: random.Random | None = None,
    ) -> None:
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        # Injectable RNG so tests can make jitter deterministic.
        self._rng = rng or random.Random()

    def _mutation_allowed(self, method: str, idempotency_key: str | None) -> bool:
        """Mutating methods retry only with an idempotency key; GET always may."""
        if method.upper() in MUTATING_METHODS:
            return idempotency_key is not None
        return True

    def _backoff(self, attempt: int, retry_after: float | None) -> float:
        """Delay before the attempt after ``attempt`` (0-indexed).

        ``Retry-After`` wins when present (capped at ``max_delay``); otherwise
        exponential base * 2**attempt with full jitter, capped at ``max_delay``.
        """
        if retry_after is not None:
            return min(retry_after, self.max_delay)
        window = min(self.base_delay * (2 ** attempt), self.max_delay)
        return self._rng.uniform(0.0, window)

    def on_status(  # pylint: disable=too-many-arguments
        self,
        *,
        status_code: int,
        attempt: int,
        method: str,
        idempotency_key: str | None,
        retry_after: float | None,
    ) -> RetryDecision:
        """Decide whether to retry after receiving ``status_code``."""
        if status_code not in RETRYABLE_STATUS_CODES:
            return RetryDecision(retry=False)
        if attempt >= self.max_retries:
            return RetryDecision(retry=False, reason="max_retries_exhausted")
        if not self._mutation_allowed(method, idempotency_key):
            return RetryDecision(retry=False, reason="mutation_without_idempotency_key")
        delay = self._backoff(attempt, retry_after)
        return RetryDecision(retry=True, delay=delay, reason=f"status_{status_code}")

    def on_exception(
        self,
        *,
        attempt: int,
        method: str,
        idempotency_key: str | None,
        reason: str,
    ) -> RetryDecision:
        """Decide whether to retry after a transport exception (timeout/conn)."""
        if attempt >= self.max_retries:
            return RetryDecision(retry=False, reason="max_retries_exhausted")
        if not self._mutation_allowed(method, idempotency_key):
            return RetryDecision(retry=False, reason="mutation_without_idempotency_key")
        delay = self._backoff(attempt, None)
        return RetryDecision(retry=True, delay=delay, reason=reason)
