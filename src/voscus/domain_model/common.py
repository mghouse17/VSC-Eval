"""Shared constants, identifiers, and validation helpers for the Voscus Phase 1
canonical domain model (Project, Session, Run, Action, Decision, Approval,
Execution).

This module intentionally mirrors the validation style already used throughout
``voscus.engine`` (plain dataclasses, explicit ``__post_init__`` validation,
``ValueError``-based domain exceptions, no third-party validation libraries)
rather than introducing a new dependency such as pydantic. Consistency with
the existing, already-audited style is preferred over a novel approach.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from datetime import UTC, datetime
from typing import Any

# ---------------------------------------------------------------------------
# Schema version
# ---------------------------------------------------------------------------

# Frozen Phase 1 canonical schema version for Project, Session, Run, Action,
# Decision, Approval, and Execution. See docs/domain-model.md "Schema Freeze
# Policy" for the compatibility and migration rules attached to this value.
# This is intentionally independent of voscus.engine.action_schema.SCHEMA_VERSION
# ("0.2.0"), which versions the Phase 0 engine-internal Action wire format and
# is not touched by this package.
CURRENT_SCHEMA_VERSION: str = "1.0"

SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({CURRENT_SCHEMA_VERSION})


class DomainModelError(ValueError):
    """Base class for all Phase 1 canonical domain-model validation errors.

    Subclassed per object (ProjectValidationError, SessionValidationError, ...)
    so callers can catch narrowly, while a bare ``except DomainModelError``
    still catches every canonical-model failure — the same convention already
    used by voscus.engine (ActionValidationError, RiskEngineError, ...).
    """


class RelationshipError(DomainModelError):
    """Raised when two canonical records reference each other inconsistently
    (cross-project, cross-session, cross-run, or cross-action linkage)."""


class LifecycleError(DomainModelError):
    """Raised when a status transition is not permitted by the object's
    documented state-transition table (see docs/domain-model.md)."""


class ExecutionAuthorizationError(DomainModelError):
    """Raised when an Execution is not authorized by its Decision/Approval
    chain (see docs/domain-model.md "Authorization Chain")."""


class ExecutionTransitionError(DomainModelError):
    """Raised when an execution status transition is not permitted by the
    canonical transition matrix (voscus.domain_model.execution_transitions).

    Defined here ONCE and re-exported (voscus.db.errors, voscus.domain_model)
    so there is a single authoritative class — never a duplicate per layer.
    The service layer also raises this for a stale compare-and-swap (the
    expected current status no longer holds); ExecutionNotFoundError, defined
    in voscus.db.errors, is the distinct "no such execution" case.
    """


# ---------------------------------------------------------------------------
# Identifiers
# ---------------------------------------------------------------------------

# UUIDv7 is time-ordered (monotonic-ish, index-friendly) and is used for every
# NEW Phase 1 canonical identifier, per docs/domain-model.md "Identifier
# Strategy". This is deliberately independent from
# voscus.engine.action_schema.Action.id, which stays UUIDv4 (Phase 0 is frozen
# and not rewritten); the canonical Action's action_id is generated with
# uuid7() and is passed as the engine Action's `id` field on conversion — the
# engine accepts any UUID and does not constrain its version.
#
# PORTABILITY: uuid.uuid7() is Python 3.14+, but the Dockerfile and the CI
# matrix both pin 3.12, so calling it made the deployed image and the pipeline
# unable to mint a single domain identifier. The generator below is hand-rolled
# per RFC 9562 §5.7 and runs on every supported interpreter.
#
# This duplicates voscus_sdk.identifiers.uuid7 ON PURPOSE. The repository
# enforces a hard import boundary in both directions — the SDK never imports
# voscus.*, and the server never imports voscus_sdk — so a shared helper is not
# expressible. The two copies must stay behaviourally identical; both carry this
# note. See tests/test_domain_model_identifiers.py, which asserts they agree.
_UUID7_VERSION = 0x7
_UUID7_VARIANT_RFC4122 = 0b10


def uuid7() -> uuid.UUID:
    """Return a new time-ordered RFC 9562 UUIDv7.

    Bit layout, most-significant first: 48 bits unix_ts_ms, 4 bits version
    (0b0111), 12 bits rand_a, 2 bits variant (0b10), 62 bits rand_b.
    """
    unix_ts_ms = time.time_ns() // 1_000_000
    # 74 random bits: 12 for rand_a, 62 for rand_b. Draw 10 bytes (80 bits).
    rand = int.from_bytes(os.urandom(10), "big")
    rand_a = (rand >> 62) & 0xFFF
    rand_b = rand & ((1 << 62) - 1)

    value = (unix_ts_ms & ((1 << 48) - 1)) << 80
    value |= _UUID7_VERSION << 76
    value |= rand_a << 64
    value |= _UUID7_VARIANT_RFC4122 << 62
    value |= rand_b
    return uuid.UUID(int=value)


def new_id() -> str:
    """Return a new UUIDv7 identifier string for a canonical domain object."""
    return str(uuid7())


def validate_id(
    name: str, value: Any, error_type: type[DomainModelError] = DomainModelError
) -> str:
    """Validate that value is a non-empty UUID string and return it unchanged.

    Any UUID version is accepted on read (a value may have been generated by
    an older or foreign system); only new_id() controls what Voscus itself
    generates going forward.
    """
    if not isinstance(value, str) or not value.strip():
        raise error_type(f"{name} must be a non-empty UUID string")
    try:
        uuid.UUID(value)
    except ValueError as exc:
        raise error_type(f"{name} must be a valid UUID string") from exc
    return value


def validate_optional_id(
    name: str, value: Any, error_type: type[DomainModelError] = DomainModelError
) -> str | None:
    """Like validate_id, but None is accepted and passed through."""
    if value is None:
        return None
    return validate_id(name, value, error_type)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return the current UTC timestamp, timezone-aware."""
    return datetime.now(UTC)


def parse_timestamp(
    value: datetime | str | None,
    *,
    name: str,
    error_type: type[DomainModelError] = DomainModelError,
    allow_none: bool = False,
) -> datetime | None:
    """Parse a timestamp field into a timezone-aware UTC datetime.

    Accepts a datetime (naive datetimes are assumed UTC and stamped
    accordingly — never silently reinterpreted as local time), an ISO 8601
    string, or (when allow_none) None.
    """
    if value is None:
        if allow_none:
            return None
        raise error_type(f"{name} is required")
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise error_type(f"{name} must be an ISO 8601 datetime string") from exc
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    raise error_type(f"{name} must be a datetime, ISO 8601 string, or None")


def format_utc(
    value: datetime | str | None,
    *,
    name: str = "timestamp",
    error_type: type[DomainModelError] = DomainModelError,
) -> str | None:
    """Serialize an instant in the one canonical wire form: ISO 8601 with ``+00:00``.

    THE single output form for every API response. The repository already emitted
    ``+00:00`` everywhere and never ``Z``, so this ratifies existing behaviour --
    but as a convention followed by ~57 independent call sites, which is exactly
    the kind of agreement that erodes one careless edit at a time. Routing them
    through one function makes it structural.

    **Accepts ``str`` as well as ``datetime``, deliberately.** Operator list
    serializers hand back values straight off the row rather than parsed
    datetimes (``list_project_sessions`` returns ``row["started_at"]``), and a
    ``datetime``-only helper would either raise there or simply be skipped --
    leaving the one surface that can still emit a legacy space-separated value
    the only surface that disagrees with the contract. Parsing first closes that.

    **Converted to UTC, not merely labelled.** ``parse_timestamp`` stamps a naive
    value as UTC but leaves an aware one on whatever offset it arrived with, so
    ``2026-01-01T07:00:00-05:00`` would otherwise be echoed back unchanged --
    the same instant, but not the canonical form, and a caller comparing two
    responses as text would order them wrongly. ``astimezone(UTC)`` is what makes
    the ``+00:00`` in this function's name true. The instant never moves; only
    its spelling does.

    This normalizes **output only**. Nothing stored is rewritten: a legacy row
    keeps its bytes and merely renders canonically.
    """
    if value is None:
        return None
    parsed = parse_timestamp(value, name=name, error_type=error_type)
    assert parsed is not None  # value was not None, so neither is the result
    return parsed.astimezone(UTC).isoformat()


def validate_timestamp_order(
    *,
    earlier_name: str,
    earlier: datetime | None,
    later_name: str,
    later: datetime | None,
    error_type: type[DomainModelError] = DomainModelError,
) -> None:
    """Raise error_type if both timestamps are present and later < earlier."""
    if earlier is not None and later is not None and later < earlier:
        raise error_type(f"{later_name} must not be before {earlier_name}")


# ---------------------------------------------------------------------------
# Strings, mappings, size limits
# ---------------------------------------------------------------------------

def validate_non_empty_string(
    name: str, value: Any, error_type: type[DomainModelError] = DomainModelError
) -> str:
    """Return the stripped string, or raise error_type."""
    if not isinstance(value, str) or not value.strip():
        raise error_type(f"{name} must be a non-empty string")
    return value.strip()


def validate_optional_string(
    name: str, value: Any, error_type: type[DomainModelError] = DomainModelError
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise error_type(f"{name} must be a string or None")
    return value


def validate_bool(
    name: str, value: Any, error_type: type[DomainModelError] = DomainModelError
) -> bool:
    if not isinstance(value, bool):
        raise error_type(f"{name} must be a bool")
    return value


# Size limits for open-ended JSON fields. These are new Phase 1 safeguards —
# Phase 0's engine.action_schema.Action.payload has no byte-size limit of its
# own, so this does not change Phase 0 behavior; it only bounds the NEW
# canonical envelope fields (parameters/metadata/settings/etc.) introduced by
# this package. See docs/domain-model.md "Payload and Metadata Limits".
MAX_PARAMETERS_BYTES: int = 65_536  # 64 KiB — canonical Action.parameters
MAX_METADATA_BYTES: int = 16_384  # 16 KiB — metadata on every canonical object
MAX_EVIDENCE_BYTES: int = 65_536  # 64 KiB — Decision.evidence


def validate_json_mapping(
    name: str,
    value: Any,
    *,
    max_bytes: int,
    error_type: type[DomainModelError] = DomainModelError,
) -> dict[str, Any]:
    """Validate value is a JSON-serializable dict within max_bytes when encoded.

    Returns a plain dict copy (never the caller's original mutable object).
    IMPORTANT: callers must pass the field's RAW value here, never a
    pre-converted ``dict(value)`` — converting first defeats the isinstance
    check below and lets a non-mapping (e.g. a string) raise a raw, unrelated
    ValueError from dict() instead of this function's domain error.
    """
    if not isinstance(value, dict):
        raise error_type(f"{name} must be a dictionary")
    try:
        encoded = json.dumps(value)
    except (TypeError, ValueError) as exc:
        raise error_type(f"{name} must be JSON-serializable") from exc
    if len(encoded.encode("utf-8")) > max_bytes:
        raise error_type(f"{name} exceeds the maximum size of {max_bytes} bytes")
    return dict(value)


def coerce_enum(
    enum_cls: type,
    value: Any,
    *,
    name: str,
    error_type: type[DomainModelError] = DomainModelError,
):
    """Return the matching enum member for value, which may already be an
    enum_cls member or its raw string value.

    Matches the leniency already established by
    voscus.engine.action_schema._parse_action_type/_parse_execution_scope,
    which accept either an enum instance or a valid raw string at
    construction time — from_dict-only coercion would be an inconsistent,
    more restrictive rule than the rest of this codebase already uses.
    """
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError:
            pass
    allowed = ", ".join(sorted(m.value for m in enum_cls))
    raise error_type(f"{name} must be one of: {allowed} (got {value!r})")


# ---------------------------------------------------------------------------
# Request identifiers (shared, Flask-independent)
# ---------------------------------------------------------------------------

# Same rules already enforced by voscus.routes.support (printable ASCII, bounded
# length). Defined here — Flask-independent — so the execution service validates
# request IDs now, and the future HTTP layer can delegate to this one validator
# rather than keeping a second, drifting copy.
REQUEST_ID_MAX_LEN: int = 128
_REQUEST_ID_RE = re.compile(r"^[\x20-\x7E]+$")
IDEMPOTENCY_KEY_MAX_LEN: int = 256
_IDEMPOTENCY_KEY_RE = re.compile(r"^[\x20-\x7E]+$")


def validate_request_id(
    value: Any, error_type: type[DomainModelError] = DomainModelError, *, name: str = "request_id"
) -> str:
    """Return a valid request id (printable ASCII, non-empty, <= 128 chars) or raise.

    A request id is for traceability only — never used as an idempotency key.
    """
    if not isinstance(value, str) or not value:
        raise error_type(f"{name} must be a non-empty string")
    if len(value) > REQUEST_ID_MAX_LEN:
        raise error_type(f"{name} must not exceed {REQUEST_ID_MAX_LEN} characters")
    if _REQUEST_ID_RE.match(value) is None:
        raise error_type(f"{name} must contain only printable ASCII characters")
    return value


def validate_idempotency_key(
    value: Any,
    error_type: type[DomainModelError] = DomainModelError,
    *,
    name: str = "idempotency_key",
) -> str:
    """Return a bounded caller-stable mutation key or raise."""
    if not isinstance(value, str) or not value.strip():
        raise error_type(f"{name} must be a non-empty string")
    key = value.strip()
    if len(key) > IDEMPOTENCY_KEY_MAX_LEN:
        raise error_type(
            f"{name} must not exceed {IDEMPOTENCY_KEY_MAX_LEN} characters"
        )
    if _IDEMPOTENCY_KEY_RE.match(key) is None:
        raise error_type(f"{name} must contain only printable ASCII characters")
    return key


# ---------------------------------------------------------------------------
# Execution request fingerprint (frozen algorithm, server-computed only)
# ---------------------------------------------------------------------------

# Discriminators keep otherwise-identical field sets from colliding across
# operation kinds. Frozen: changing these strings changes every fingerprint.
FINGERPRINT_OP_CREATE: str = "create_execution"
FINGERPRINT_OP_RETRY: str = "create_retry"


def compute_request_fingerprint(  # pylint: disable=too-many-arguments
    *,
    operation: str,
    action_id: str,
    decision_id: str,
    approval_id: str | None,
    project_id: str | None,
    session_id: str | None,
    run_id: str | None,
    executor_type: str,
    executor_id: str,
    retry_of_execution_id: str | None = None,
) -> str:
    """SHA-256 hexdigest over a canonical, sorted, compact JSON of an operation
    discriminator plus the semantic execution-request fields.

    FROZEN algorithm — the server computes this exclusively; it is never a
    public method input. Retry fingerprints include retry_of_execution_id so
    that retries of different parent Executions cannot be mistaken for
    equivalent requests. Deliberately EXCLUDES request_id, idempotency_key,
    timestamps, and free-form metadata — those are not part of what makes two
    execution requests semantically "the same".
    """
    payload: dict[str, Any] = {
        "operation": operation,
        "action_id": action_id,
        "decision_id": decision_id,
        "approval_id": approval_id,
        "project_id": project_id,
        "session_id": session_id,
        "run_id": run_id,
        "executor_type": executor_type,
        "executor_id": executor_id,
    }
    if retry_of_execution_id is not None:
        payload["retry_of_execution_id"] = retry_of_execution_id
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
