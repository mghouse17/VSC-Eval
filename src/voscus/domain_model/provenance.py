"""The reserved ``voscus.*`` metadata namespace — observational provenance only.

Three keys record *where a Run came from*: which SDK version issued it, which
framework the integration was driving, and which logical environment the caller
says it was. They live inside the existing ``metadata`` object rather than in
columns because nothing reads them yet; promoting them to typed columns is a
later migration if indexed filtering or enforcement ever needs it.

**What these values are not.** They never feed authorization, policy evaluation,
lifecycle state, idempotency identity, or hierarchy validation. That is what makes
self-reporting acceptable: the server receives one JSON body and genuinely cannot
distinguish a key the SDK set from one a caller typed by hand — moving the signal
to a header only relocates the problem. So the contract is honest about what it
is. The SDK *owns* ``voscus.sdk_version`` in the sense that it overwrites any
caller value on the way out; the server validates shape and records the result as
**attested provenance, never verified fact**.

The namespace is closed. An unrecognised ``voscus.*`` key is refused rather than
stored, so caller metadata cannot quietly homestead a reserved prefix and then
depend on it.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Mapping

from voscus.domain_model.common import DomainModelError

__all__ = [
    "ProvenanceValidationError",
    "RESERVED_PREFIX",
    "SDK_VERSION_KEY",
    "FRAMEWORK_KEY",
    "ENVIRONMENT_KEY",
    "RESERVED_METADATA_KEYS",
    "validate_provenance_metadata",
    "without_provenance",
]


class ProvenanceValidationError(DomainModelError):
    """A reserved ``voscus.*`` metadata key is unknown or malformed.

    A ``DomainModelError`` so the routes render it as ``400 invalid_request``:
    this is a malformed request, not a lifecycle conflict.
    """


RESERVED_PREFIX = "voscus."

SDK_VERSION_KEY = "voscus.sdk_version"
FRAMEWORK_KEY = "voscus.framework"
ENVIRONMENT_KEY = "voscus.environment"

# A label, not free text: lowercase token characters only, so a value stays
# safe to render in a report or group by without escaping.
#
# UNANCHORED BY DESIGN -- the anchoring is `fullmatch`'s job below. `^...$` with
# `.match()` does NOT mean "the whole string": `$` also matches immediately
# before a trailing newline, so `"ci\n"` passed that spelling and a newline
# reached storage, which is precisely the value this pattern exists to exclude.
# `fullmatch` anchors both ends with no newline exemption.
_LABEL = re.compile(r"[a-z0-9._-]+")

# Every key the namespace admits, with its shape. The `pattern` is None for
# sdk_version because a version string legitimately carries characters a label
# does not (``1.0.0rc1+build.5``); it is still length-capped and non-empty.
RESERVED_METADATA_KEYS: Mapping[str, dict[str, Any]] = MappingProxyType({
    SDK_VERSION_KEY: {"max_length": 64, "pattern": None},
    FRAMEWORK_KEY: {"max_length": 64, "pattern": _LABEL},
    # An OPEN BOUNDED LABEL, not a closed enum. `development`, `staging`,
    # `production` and `ci` are the conventional values and are documented as
    # examples -- real deployments also use `qa`, `sandbox`, `preprod` and
    # per-tenant names, and since this is observational provenance an
    # unrecognised label costs nothing. Narrowing it to an enum later is a
    # validation-and-docs change, not a migration.
    ENVIRONMENT_KEY: {"max_length": 32, "pattern": _LABEL},
})


def validate_provenance_metadata(metadata: Mapping[str, Any]) -> None:
    """Raise :class:`ProvenanceValidationError` unless every reserved key is valid.

    Ordinary metadata keys are ignored entirely — this validates the reserved
    namespace, not the object as a whole (size and payload safety are checked
    elsewhere and still apply).

    Called from the **service**, not only the route, so a direct
    ``SessionRunLifecycleService`` caller cannot bypass it.
    """
    for key, value in metadata.items():
        if not key.startswith(RESERVED_PREFIX):
            continue
        rule = RESERVED_METADATA_KEYS.get(key)
        if rule is None:
            raise ProvenanceValidationError(
                f"{key!r} is not a recognised reserved metadata key; the "
                f"{RESERVED_PREFIX}* namespace admits only "
                f"{', '.join(sorted(RESERVED_METADATA_KEYS))}"
            )
        if not isinstance(value, str) or not value:
            raise ProvenanceValidationError(f"{key!r} must be a non-empty string")
        if len(value) > rule["max_length"]:
            raise ProvenanceValidationError(
                f"{key!r} must not exceed {rule['max_length']} characters"
            )
        pattern = rule["pattern"]
        if pattern is not None and pattern.fullmatch(value) is None:
            raise ProvenanceValidationError(
                f"{key!r} must match {pattern.pattern} (lowercase label characters)"
            )


def without_provenance(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """``metadata`` with the recognised reserved keys removed, for fingerprinting.

    Provenance does not participate in idempotency identity, so a retry issued
    after an SDK upgrade must still replay rather than conflict. Fingerprinting
    the raw metadata would make ``voscus.sdk_version`` part of the request's
    identity and turn that upgrade into a ``409``.

    Removal is by **explicit key**, not by prefix. Stripping everything matching
    ``voscus.*`` would let an unrecognised reserved key silently drop out of
    identity; refusing it (``validate_provenance_metadata``) and excluding only
    the known three keeps the two rules independent, so neither one quietly
    covers for a gap in the other.
    """
    return {key: value for key, value in metadata.items() if key not in RESERVED_METADATA_KEYS}
