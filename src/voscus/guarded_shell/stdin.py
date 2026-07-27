"""Strict stdin binding (S11).

Phase-1 supports only DEVNULL / bounded immutable bytes / bounded immutable
UTF-8 text. A size-checked, secret-safe binding (content SHA-256, or keyed HMAC
when secret-classified) enters both fingerprints. Interactive / inherited stdin
is not representable and is therefore rejected.
"""

from __future__ import annotations

from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import InvalidStdinError
from voscus.guarded_shell.models import StdinMode, StdinPolicy
from voscus.guarded_shell.redaction import hmac_bind, sha256_hex

__all__ = ["assess_stdin"]


def assess_stdin(policy: StdinPolicy, config: GuardedShellConfig) -> str:
    """Validate the stdin policy against limits and return a fingerprint binding.

    Raises ``InvalidStdinError`` when the payload exceeds the configured size.
    """
    if policy.mode is StdinMode.DEVNULL:
        return "devnull"
    data = policy.content_bytes()
    if len(data) > config.max_stdin_bytes:
        raise InvalidStdinError(detail="stdin exceeds the configured size limit")
    if policy.secret:
        return f"secret:{hmac_bind(config.hmac_key, data.decode('latin-1'))}"
    return f"{policy.mode.value}:{sha256_hex(data)}"
