"""Gunicorn configuration for Voscus Core — authoritative single-worker enforcement.

Phase 0 policy-reload and in-memory database/policy state are process-local, so
more than one gunicorn worker would produce split-brain decisions after a reload
(each worker holding a different policy version and its own SQLite connection).

This config is the authoritative enforcement of the single-worker constraint at
the gunicorn layer: ``workers`` is pinned to 1 (which also overrides any
``WEB_CONCURRENCY`` default), and ``on_starting`` refuses to boot if the effective
worker count — after any command-line or environment override — is anything other
than 1. The image CMD's ``--workers 1`` flag and the ``VOSCUS_WORKERS`` env guard
in ``create_app`` remain as cooperating declarative layers (defense-in-depth), but
this is the layer that makes an override fail fast instead of silently running.
"""

workers = 1


def on_starting(server):
    """Abort master startup unless exactly one worker is configured.

    Runs once in the gunicorn master before any worker forks. ``server.cfg.workers``
    is the effective, fully-resolved worker count, so a ``--workers N`` command-line
    override (or ``WEB_CONCURRENCY``) is caught here rather than silently honored.
    """
    configured = int(server.cfg.workers)
    if configured != 1:
        raise RuntimeError(
            "Voscus Phase 0 requires exactly 1 gunicorn worker "
            "(policy and database state are process-local); "
            f"refusing to start with workers={configured}."
        )
