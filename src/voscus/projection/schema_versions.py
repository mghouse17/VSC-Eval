"""Two versioning axes, two explicit public names.

The codebase persists **two unrelated** version concepts in columns that share
the name ``schema_version``:

``action_payload_schema_version``
    from ``actions.schema_version`` (``'0.2.0'``) — the Phase 0 engine action
    **payload** contract.

``domain_schema_version``
    from ``decisions.schema_version`` (``'1.0'``) — the Decision / canonical
    **domain-model** contract.

**They are independent axes and are never comparable.** ``0.2.0`` is not "older
than" ``1.0``; the two count different things, and nothing in this codebase
compares them. The values differ for a historical reason recorded in migration
006, not because one record lags the other.

Any new timeline, replay, or normalized-history projection uses the explicit
names. A bare ``schema_version`` in a body that could carry either axis is
exactly the ambiguity this module exists to prevent, so
:func:`assert_no_ambiguous_version_field` lets a projection self-check.

Legacy note: three existing responses (approvals detail, approval resolution,
executions) emit a bare ``schema_version`` incidentally, via ``**to_dict()``
spreads. Each carries only ONE axis, so it is unambiguous in context, and it is
deliberately left alone — no test asserts it, ``docs/api.md`` never promised
it, and the SDK silently preserves unknown fields, so consumers cannot be
enumerated. Preserved, not churned.

Persistence column names are unchanged: this is semantic clarity at the public
boundary, not database churn.
"""

from __future__ import annotations

from typing import Any, Mapping

__all__ = [
    "ACTION_PAYLOAD_SCHEMA_VERSION_FIELD",
    "AMBIGUOUS_VERSION_FIELD",
    "DOMAIN_SCHEMA_VERSION_FIELD",
    "action_payload_version_fields",
    "assert_no_ambiguous_version_field",
    "domain_version_fields",
]

ACTION_PAYLOAD_SCHEMA_VERSION_FIELD = "action_payload_schema_version"
DOMAIN_SCHEMA_VERSION_FIELD = "domain_schema_version"

#: The name a new projection must never emit — it does not say which axis.
AMBIGUOUS_VERSION_FIELD = "schema_version"


class AmbiguousVersionFieldError(ValueError):
    """A projection emitted a bare ``schema_version``."""


def action_payload_version_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    """Project an ``actions`` row's version onto its explicit public name.

    Returns an empty mapping when the row carries no version, so a caller can
    splat this unconditionally without emitting a null-valued key.
    """
    value = row.get(AMBIGUOUS_VERSION_FIELD)
    return {} if value is None else {ACTION_PAYLOAD_SCHEMA_VERSION_FIELD: value}


def domain_version_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    """Project a ``decisions`` (or other canonical) row's version, likewise."""
    value = row.get(AMBIGUOUS_VERSION_FIELD)
    return {} if value is None else {DOMAIN_SCHEMA_VERSION_FIELD: value}


def assert_no_ambiguous_version_field(payload: Mapping[str, Any]) -> None:
    """Raise if ``payload`` contains a bare ``schema_version``.

    For new projections to call on themselves. Checks the top level only: the
    ambiguity is about what a *consumer of this response* reads, and a nested
    verbatim domain object carries its own already-documented meaning.
    """
    if AMBIGUOUS_VERSION_FIELD in payload:
        raise AmbiguousVersionFieldError(
            f"projection emits a bare {AMBIGUOUS_VERSION_FIELD!r}, which does not "
            f"say which versioning axis it means; use "
            f"{ACTION_PAYLOAD_SCHEMA_VERSION_FIELD!r} or "
            f"{DOMAIN_SCHEMA_VERSION_FIELD!r}"
        )
