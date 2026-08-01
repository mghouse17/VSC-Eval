"""Pre-persistence credential gate for caller-supplied action payloads.

The audit found that ``/decisions`` persists the caller's payload into the
action row and into audit metadata *regardless of the outcome* — including on
BLOCK. The existing ``payload_contains_regex`` policy condition does not close
this: it is a POLICY RULE evaluated during ``evaluate_action``, so by the time it
fires the payload is already on its way to durable storage, and a deployment
whose policy omits that rule has no protection at all.

This gate runs BEFORE ``persist_evaluation``: a payload carrying high-confidence
credential material is rejected with 400 and never persisted.

Rejection, not redaction
------------------------
A structurally redacted secret still persists its shape, its location and the
fact that a credential was present at that path — and redaction has to be
perfect on the first pass, because the row is durable and the audit log is
append-only. Refusing the request is the honest, reversible answer: the caller
still holds the payload and can resubmit it without the credential.

Deliberately narrow
-------------------
This gate rejects on a POSITIVE credential match and nothing else. It does not
impose its own size, depth or key-count bounds, and it does not reject a payload
whose scan truncated.

That restraint is deliberate. The engine already fails closed on a payload it
cannot fully scan: ``payload_contains_regex`` returns a BLOCK carrying a stable
``payload_scan_stop_reason`` (``node_limit``, ``max_bytes``, ...), which is a
persisted, audited GOVERNANCE decision. Rejecting those inputs here at the
transport layer would pre-empt that path, replacing a recorded decision with a
bare 400 and removing a tested guarantee. A narrower gate that adds a protection
without removing one is worth more than a broad gate that trades them.

The scan itself is bounded by ``ObserverLimits`` (total bytes, elapsed time,
match count), so a pathological payload cannot make this gate expensive.

Known limitation: an oversized payload that the engine BLOCKs is still persisted
with that decision. That is a narrower version of the audit's finding and is
recorded as such rather than papered over — closing it means bounding what the
action row stores, which is a schema change beyond this gate.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from voscus.observers import content_scan
from voscus.observers.models import ObserverLimits

__all__ = [
    "PayloadSafetyVerdict",
    "assess_payload_safety",
]


@dataclass(frozen=True)
class PayloadSafetyVerdict:
    """Outcome of the gate. ``safe=False`` must abort before persistence."""

    safe: bool
    code: str | None = None
    message: str | None = None
    # Detected credential TYPES only — never the matched value, and never a
    # location that would narrow down where in the payload the secret sits.
    secret_types: tuple[str, ...] = ()

    @property
    def audit_metadata(self) -> dict[str, Any]:
        """Metadata safe to write to the append-only audit log."""
        return {
            "audit_schema_version": "1.0",
            "rejection_code": self.code,
            "secret_types": list(self.secret_types),
        }


def assess_payload_safety(
    payload: Any,
    *,
    observer_limits: ObserverLimits | None = None,
) -> PayloadSafetyVerdict:
    """Decide whether ``payload`` may be persisted.

    Fails closed on a payload that cannot be serialized for inspection: storing
    something unexaminable is exactly what this gate exists to prevent.
    """
    if payload is None:
        return PayloadSafetyVerdict(safe=True)

    try:
        serialized = json.dumps(payload, sort_keys=True, default=str)
    except Exception:  # pylint: disable=broad-except
        # Deliberately broad. `default=str` invokes caller-influenced __str__,
        # which can raise anything at all. Whatever the reason, the payload
        # could not be rendered for inspection — and the whole point of this
        # gate is that something unexaminable must not be stored. Narrowing to
        # (TypeError, ValueError) would let an arbitrary exception escape as a
        # 500, which skips the audit event and returns a misleading error.
        return PayloadSafetyVerdict(
            safe=False,
            code="payload_not_inspectable",
            message="Payload could not be serialized for safety inspection.",
        )

    scan = content_scan.scan_text(serialized, observer_limits or ObserverLimits())
    if scan.secret_detected:
        return PayloadSafetyVerdict(
            safe=False,
            code="payload_contains_credential_material",
            message=(
                "Payload appears to contain credential material and was not "
                "stored. Remove the credential and resubmit."
            ),
            secret_types=tuple(scan.secret_types),
        )

    # A truncated scan is NOT rejected here: the engine's own bounded payload
    # scan fails closed with a BLOCK and a stable stop reason, and pre-empting
    # that would remove a tested governance guarantee.
    return PayloadSafetyVerdict(safe=True)
