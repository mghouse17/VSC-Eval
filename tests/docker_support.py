"""Shared Docker gating for the container-level proof suites.

``xfail_strict`` does not prevent a SKIP, so a Docker job whose daemon went
missing would report green while proving nothing. ``VOSCUS_REQUIRE_DOCKER=1``
converts the guard from "skip" to "fail", and CI sets it immediately after its
own ``docker info`` gate — so the containment and outage proofs are structurally
incapable of passing vacuously.
"""

from __future__ import annotations

import functools
import os
import shutil
import subprocess

import pytest

REQUIRE_DOCKER_ENV = "VOSCUS_REQUIRE_DOCKER"
RELEASE_IMAGES_ENV = "VOSCUS_USE_RELEASE_IMAGES"
RELEASE_IMAGES_FILE = "docker-compose.release-images.yml"


def _enabled(name: str) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    raise RuntimeError(f"{name} has unrecognised boolean value {raw!r}")


def release_images_enabled() -> bool:
    """Whether this proof must pull and run the immutable release images."""
    return _enabled(RELEASE_IMAGES_ENV)


def release_image_compose_args() -> list[str]:
    """The fixed release overlay, never an environment-supplied path."""
    return ["-f", RELEASE_IMAGES_FILE] if release_images_enabled() else []


def _run(*command: str, timeout: int = 30) -> bool:
    try:
        result = subprocess.run(
            list(command), capture_output=True, timeout=timeout, check=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


@functools.lru_cache(maxsize=1)
def docker_ready() -> bool:
    """Whether a Docker daemon AND the compose plugin are usable."""
    if shutil.which("docker") is None:
        return False
    return _run("docker", "info") and _run("docker", "compose", "version")


def docker_required() -> bool:
    """Whether an unavailable daemon must fail the run instead of skipping it."""
    return _enabled(REQUIRE_DOCKER_ENV)


def require_docker() -> None:
    """Gate a Docker test. Call at the top of the test body, not at import."""
    if docker_ready():
        return
    message = "Docker daemon or compose plugin is not reachable"
    if docker_required():
        pytest.fail(f"{message} and {REQUIRE_DOCKER_ENV} is set")
    pytest.skip(message)
