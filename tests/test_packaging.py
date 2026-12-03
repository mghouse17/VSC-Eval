"""Release-packaging contract: pyproject metadata, shipped data files, license,
and the documented local-server command.

These are static checks; the full build-and-install proof (wheel into a clean
venv, `voscus` run from an unrelated directory) is a release verification step
documented in docs/cli.md.
"""

from __future__ import annotations

import importlib
import tomllib
from pathlib import Path

from voscus_sdk.version import __version__ as sdk_version

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PYPROJECT = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_console_script_resolves_to_cli_main():
    target = _PYPROJECT["project"]["scripts"]["voscus"]
    module_name, func_name = target.split(":")
    func = getattr(importlib.import_module(module_name), func_name)
    assert callable(func)
    assert target == "voscus.cli:main"


def test_version_is_single_sourced_from_sdk():
    assert "version" in _PYPROJECT["project"]["dynamic"]
    assert _PYPROJECT["tool"]["setuptools"]["dynamic"]["version"] == {
        "attr": "voscus_sdk.version.__version__"
    }
    assert sdk_version


def test_package_data_globs_match_runtime_files():
    package_data = _PYPROJECT["tool"]["setuptools"]["package-data"]
    for package, globs in package_data.items():
        package_dir = _REPO_ROOT / "src" / package
        for pattern in globs:
            assert list(package_dir.glob(pattern)), f"{package}/{pattern} matches nothing"
    # Every migration the runner applies must be covered, or installed DBs break.
    migrations = list((_REPO_ROOT / "src" / "voscus" / "db" / "migrations").glob("*"))
    assert migrations
    assert all(path.suffix == ".sql" for path in migrations if path.is_file())


def test_license_is_apache_2():
    assert _PYPROJECT["project"]["license"] == "Apache-2.0"
    text = (_REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in text and "Version 2.0, January 2004" in text


def test_readme_local_server_command_is_single_threaded():
    # The app holds one SQLite connection per process; Flask's threaded dev
    # server serves requests on other threads, which SQLite rejects, so every
    # database route returns 500. The documented command must keep the flag.
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    run_lines = [line for line in readme.splitlines() if "flask --app wsgi run" in line]
    assert run_lines
    assert all("--without-threads" in line for line in run_lines)


def test_distribution_name_and_pypi_readme_is_self_contained():
    # The source repository is private, so the PyPI page must not depend on
    # relative links (they 404 on pypi.org) or on the repository at all.
    assert _PYPROJECT["project"]["name"] == "voscus-cli"
    readme_name = _PYPROJECT["project"]["readme"]
    text = (_REPO_ROOT / readme_name).read_text(encoding="utf-8")
    assert "](" not in text, "PyPI readme must not contain markdown links"
    assert "github.com" not in text


def test_project_urls_point_at_the_public_repository():
    # PyPI metadata is immutable per version: the links must be right before upload.
    urls = _PYPROJECT["project"]["urls"]
    assert set(urls) >= {"Homepage", "Repository", "Issues", "Documentation"}
    assert all(u.startswith("https://github.com/mghouse17/VSC-Eval") for u in urls.values())


def test_pypi_publishing_uses_trusted_publishing_without_stored_tokens():
    """PyPI's pending publisher trusts `.github/workflows/publish.yml` by name,
    so the file name is part of the contract. Only the publish job may mint the
    short-lived OIDC credential; the build job never can; no stored secret is
    used at all (docs: CONTRIBUTING.md "Releasing")."""
    import yaml  # pylint: disable=import-outside-toplevel

    path = _REPO_ROOT / ".github" / "workflows" / "publish.yml"
    text = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)

    assert "secrets." not in text
    assert workflow["permissions"] == {}
    jobs = workflow["jobs"]
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["publish"]["permissions"] == {"id-token": "write"}
    assert jobs["publish"]["needs"] == "build"
    assert "environment" not in jobs["publish"]  # the pending publisher has none
    steps = [step.get("uses", "") for step in jobs["publish"]["steps"]]
    assert "pypa/gh-action-pypi-publish@release/v1" in steps
