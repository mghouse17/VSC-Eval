"""Server-computed request and assessment fingerprints (D6, S6).

Two SHA-256 hexdigests over canonical, sorted, compact JSON. Secret-bearing
inputs are represented only by keyed HMAC bindings (via the assessors), never
plain-hashed. The executor refuses to run if either differs from a freshly
recomputed value.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from voscus.guarded_shell.models import ShellActionRequest

__all__ = ["compute_request_fingerprint", "compute_assessment_fingerprint"]


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_request_fingerprint(  # pylint: disable=too-many-arguments
    request: ShellActionRequest,
    *,
    resolved_executable: str | None,
    redacted_argv: tuple[str, ...],
    env_digest: str,
    secret_bindings: dict[str, str],
    stdin_binding: str,
) -> str:
    """Fingerprint the exact caller intent (secret-safe)."""
    return _digest(
        {
            "executable": request.executable,
            "resolved_executable": resolved_executable,
            "redacted_argv": list(redacted_argv),
            "working_directory": request.working_directory,
            "env_digest": env_digest,
            "secret_bindings": dict(sorted(secret_bindings.items())),
            "timeout_seconds": request.timeout_seconds,
            "declared_network": request.declared_network.to_dict(),
            "declared_paths": list(request.declared_paths),
            "stdin_binding": stdin_binding,
        }
    )


def compute_assessment_fingerprint(state: dict[str, Any]) -> str:
    """Fingerprint the security-relevant observed state (D6)."""
    return _digest(state)
