"""The immutable release overlay changes image sourcing and nothing else."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
# pylint: disable=too-many-ancestors

import yaml

from scripts.verify_image_immutability import is_immutable_reference
from tests import docker_support

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / docker_support.RELEASE_IMAGES_FILE

BACKEND = (
    "ghcr.io/mghouse17/voscus-backend@"
    "sha256:17de557d1ed2c2bdbcf18c9aa3f250a451e7baee1fb8a4a4852909d1a249ae8a"
)
AGENT = (
    "ghcr.io/mghouse17/voscus-agent@"
    "sha256:32ff116495640045a10487bede98641fd67150e52ab97eac8db5626d03144853"
)
ROUTER = (
    "ghcr.io/mghouse17/voscus-router@"
    "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
)


class _Loader(yaml.SafeLoader):
    """Treat Compose's reset tag as its scalar value for raw-overlay tests."""


def _reset(loader, node):
    return loader.construct_scalar(node)


_Loader.add_constructor("!reset", _reset)


def _services() -> dict:
    return yaml.load(OVERLAY.read_text(encoding="utf-8"), Loader=_Loader)["services"]


def test_release_overlay_preserves_the_exact_service_vocabulary():
    assert set(_services()) == {
        "voscus",
        "voscus-provider-gateway",
        "voscus-git-transport",
        "voscus-reconciler",
        "voscus-router",
        "voscus-agent-sandbox",
        "voscus-production-agent",
    }


def test_release_overlay_changes_only_build_and_image_fields():
    for name, service in _services().items():
        assert set(service) <= {"build", "image"}, name
        assert is_immutable_reference(service["image"]), name
        if name != "voscus-router":
            assert "build" in service, name


@pytest.mark.parametrize(
    ("services", "reference"),
    [
        (
            {
                "voscus",
                "voscus-provider-gateway",
                "voscus-git-transport",
                "voscus-reconciler",
            },
            BACKEND,
        ),
        ({"voscus-agent-sandbox", "voscus-production-agent"}, AGENT),
        ({"voscus-router"}, ROUTER),
    ],
)
def test_release_services_use_their_declared_shared_artifact(services, reference):
    actual = _services()
    assert {name for name, spec in actual.items() if spec["image"] == reference} == services


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_release_image_mode_uses_only_the_fixed_overlay(monkeypatch, value):
    monkeypatch.setenv(docker_support.RELEASE_IMAGES_ENV, value)
    assert docker_support.release_image_compose_args() == [
        "-f",
        docker_support.RELEASE_IMAGES_FILE,
    ]


def test_release_image_mode_is_off_by_default(monkeypatch):
    monkeypatch.delenv(docker_support.RELEASE_IMAGES_ENV, raising=False)
    assert not docker_support.release_image_compose_args()


def test_release_image_mode_rejects_ambiguous_values(monkeypatch):
    monkeypatch.setenv(docker_support.RELEASE_IMAGES_ENV, "sometimes")
    with pytest.raises(RuntimeError, match=re.escape(docker_support.RELEASE_IMAGES_ENV)):
        docker_support.release_image_compose_args()


def test_ci_uses_exact_images_only_for_trusted_runs():
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text("utf-8"))
    job = workflow["jobs"]["docker-containment"]
    steps = {step["name"]: step for step in job["steps"]}
    install = steps["Install test dependencies"]
    assert "python -m pip install --upgrade pip" in install["run"]
    assert "pip install -r requirements-dev.txt" in install["run"]
    assert steps["Prepare Docker evidence directory"]["run"] == (
        "mkdir -p docker-evidence"
    )

    assert job["permissions"] == {"contents": "read", "packages": "read"}
    selector = job["env"][docker_support.RELEASE_IMAGES_ENV]
    assert "github.event_name != 'pull_request'" in selector
    assert "github.event.pull_request.head.repo.full_name == github.repository" in selector

    login = steps["Authenticate trusted exact-image proof to GHCR"]
    assert login["if"] == f"env.{docker_support.RELEASE_IMAGES_ENV} == '1'"
    assert "secrets.GITHUB_TOKEN" in login["run"]
    assert "docker login ghcr.io" in login["run"]
