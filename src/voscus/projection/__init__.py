"""Public-facing projections: domain/persistence shapes rendered for callers.

Flask-independent and reusable, following the precedent set by
``voscus.approvals`` — a route wraps these thinly rather than assembling
response bodies itself.

The first inhabitant is the schema-version naming contract, which exists
because two unrelated versioning axes are both persisted in columns literally
named ``schema_version``.
"""

from voscus.projection.schema_versions import (
    ACTION_PAYLOAD_SCHEMA_VERSION_FIELD,
    AMBIGUOUS_VERSION_FIELD,
    DOMAIN_SCHEMA_VERSION_FIELD,
    action_payload_version_fields,
    assert_no_ambiguous_version_field,
    domain_version_fields,
)

__all__ = [
    "ACTION_PAYLOAD_SCHEMA_VERSION_FIELD",
    "AMBIGUOUS_VERSION_FIELD",
    "DOMAIN_SCHEMA_VERSION_FIELD",
    "action_payload_version_fields",
    "assert_no_ambiguous_version_field",
    "domain_version_fields",
]
