"""Server-computed request and assessment fingerprints (D8, R5, R20).

Two SHA-256 hexdigests over canonical, sorted, compact JSON — the same style as
``voscus.domain_model.common.compute_request_fingerprint``. The request
fingerprint binds caller intent (including exact write content and the exact set
of directories a nested mkdir will create); the assessment fingerprint binds the
security-relevant observed state. The executor refuses to run if either differs
from a freshly recomputed value.

These functions are pure and never a public method input.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

__all__ = ["compute_request_fingerprint", "compute_assessment_fingerprint"]


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_request_fingerprint(  # pylint: disable=too-many-arguments
    *,
    operation: str,
    resolved_source: str,
    resolved_destination: str | None,
    overwrite: bool,
    recursive: bool,
    create_parents: bool,
    directories_to_create: tuple[str, ...],
    content_sha256: str | None,
) -> str:
    """Fingerprint the exact caller intent (R5)."""
    return _digest(
        {
            "operation": operation,
            "resolved_source": resolved_source,
            "resolved_destination": resolved_destination,
            "overwrite": overwrite,
            "recursive": recursive,
            "create_parents": create_parents,
            "directories_to_create": list(directories_to_create),
            "content_sha256": content_sha256,
        }
    )


def compute_assessment_fingerprint(state: dict[str, Any]) -> str:
    """Fingerprint the security-relevant observed state (R5/R20).

    ``state`` is assembled by the preflight from type-aware identity, git status,
    sensitivity, impact, and reversibility. Keys with ``None`` values are kept so
    an absent-vs-present transition still changes the digest.
    """
    return _digest(state)
