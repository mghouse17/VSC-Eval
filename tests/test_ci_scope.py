"""CI scope routing: small changes stay small, anything unknown or shared goes full."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_scope  # noqa: E402  pylint: disable=wrong-import-position,import-error


@pytest.fixture(name="repo")
def _repo(tmp_path):
    tests = tmp_path / "tests"
    (tests / "sdk").mkdir(parents=True)
    (tests / "test_alpha.py").write_text("from voscus.pkg import alpha\n")
    (tests / "test_pkg_beta.py").write_text("x = 1\n")
    (tests / "test_user_of_alpha.py").write_text("import voscus.pkg.alpha\n")
    (tests / "sdk" / "test_client.py").write_text("x = 1\n")
    (tests / "test_benchmarks.py").write_text("x = 1\n")
    return tmp_path


def _scope(repo, *paths, **kw):
    return ci_scope.scope(list(paths), repo, **kw)


@pytest.mark.parametrize("path", [
    "README.md", "docs/api.md", "PLANS.md", ".claude/agents/test-runner.md",
    ".claude/skills/finish/SKILL.md", "LICENSE", ".gitignore",
])
def test_docs_need_nothing(repo, path):
    result = _scope(repo, path)
    assert (result.level, result.tests, result.lint, result.docker) == ("docs", (), False, False)


def test_a_local_source_change_runs_its_direct_and_importing_tests(repo):
    result = _scope(repo, "src/voscus/pkg/alpha.py")
    assert result.level == "scoped" and result.lint
    assert result.tests == ("tests/test_alpha.py", "tests/test_user_of_alpha.py")


def test_source_that_no_test_reaches_goes_full(repo):
    assert _scope(repo, "src/voscus/other/gamma.py").level == "full"


def test_a_package_level_import_counts_as_a_dependent_test(repo):
    (repo / "tests" / "test_pkg_api.py").write_text("from voscus.pkg import run\n")
    assert "tests/test_pkg_api.py" in _scope(repo, "src/voscus/pkg/gamma.py").tests


def test_prefixed_test_names_are_found(repo):
    assert "tests/test_pkg_beta.py" in _scope(repo, "src/voscus/pkg/beta.py").tests


def test_a_changed_test_file_runs_alone_without_lint(repo):
    result = _scope(repo, "tests/test_alpha.py")
    assert (result.level, result.tests, result.lint) == ("scoped", ("tests/test_alpha.py",), False)


def test_benchmark_and_hook_changes_map_to_their_tests(repo):
    assert _scope(repo, "benchmarks/x.py").tests == ("tests/test_benchmarks.py",)


@pytest.mark.parametrize("path", [
    "src/voscus/db/store.py", "src/voscus/db/migrations/044_x.sql", "src/voscus/engine/policy_engine.py",
    "src/voscus/domain_model/run.py", "src/voscus/transport/client.py", "policies/default.yaml",
    "src/voscus/bundled_policies/claude_code.yaml", "src/voscus/config.py", "pyproject.toml",
    "requirements-dev.txt", "Dockerfile", "docker-compose.yml", "tests/conftest.py",
    ".github/workflows/ci.yml", "containment/nginx.conf", "src/voscus/routes/support.py",
])
def test_shared_or_structural_paths_go_full(repo, path):
    assert _scope(repo, path).level == "full"


@pytest.mark.parametrize("path", ["Makefile", "data.csv", "weird/tool.py", "setup.cfg"])
def test_unknown_paths_go_full_instead_of_being_guessed(repo, path):
    assert _scope(repo, path).level == "full"


@pytest.mark.parametrize("path", [
    "tests/agent_runtime_support.py", "tests/__init__.py", "tests/factories.py",
    "src/voscus/anything/errors.py", "src/voscus_sdk/models/runs.py",
    "scripts/container_smoke.py",
])
def test_helpers_shared_names_and_untested_scripts_go_full(repo, path):
    assert _scope(repo, path).level == "full"


def test_a_script_with_its_own_test_stays_scoped(repo):
    (repo / "tests" / "test_review_scope.py").write_text("x = 1\n")
    assert _scope(repo, "scripts/review_scope.py").tests == ("tests/test_review_scope.py",)


@pytest.mark.parametrize("name", [
    "tests/test_q --co.py", "tests/test_x\nlevel=docs.py", "tests/test_$(id).py",
    "tests/test_a;b.py", "tests/test_'q'.py",
])
def test_unsafe_paths_fail_the_run_instead_of_being_passed_on(repo, name):
    with pytest.raises(ci_scope.UnsafePathError):
        _scope(repo, name)
    (repo / "tests" / name.split("/", 1)[1]).write_text("x = 1\n")
    with pytest.raises(ci_scope.UnsafePathError):
        ci_scope.shard(repo, 1, 2)


def test_cli_exits_nonzero_on_an_unsafe_path_without_echoing_it(repo, capsys, monkeypatch):
    monkeypatch.chdir(repo)
    assert ci_scope.main(["tests/test_$(id).py"]) == 2
    assert "$(id)" not in capsys.readouterr().err


def test_the_ci_scope_script_itself_goes_full(repo):
    assert _scope(repo, "scripts/ci_scope.py").level == "full"


def test_the_four_real_shards_cover_every_test_file_exactly_once():
    every = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "tests").rglob("test_*.py"))
    shards = [ci_scope.shard(ROOT, i, 4) for i in (1, 2, 3, 4)]
    assert sorted(f for s in shards for f in s) == every
    assert all(s for s in shards)


def test_one_shared_path_makes_a_mixed_change_full(repo):
    assert _scope(repo, "README.md", "src/voscus/db/store.py").level == "full"


def test_too_many_dependent_tests_means_full(repo, monkeypatch):
    monkeypatch.setattr(ci_scope, "MAX_SCOPED_TEST_FILES", 1)
    assert _scope(repo, "src/voscus/pkg/alpha.py").level == "full"


def test_full_flag_forces_everything_even_for_docs(repo):
    result = _scope(repo, "README.md", full=True)
    assert (result.level, result.lint, result.docker) == ("full", True, True)


@pytest.mark.parametrize("path", ["src/voscus/db/store.py", "pyproject.toml", "Makefile"])
def test_a_full_run_always_includes_the_docker_proof(repo, path):
    assert _scope(repo, path).docker is True


def test_shards_partition_every_test_file_exactly_once(repo):
    parts = [ci_scope.shard(repo, i, 3) for i in (1, 2, 3)]
    flat = [f for part in parts for f in part]
    assert sorted(flat) == sorted(set(flat)) and len(flat) == 5
    assert parts == [ci_scope.shard(repo, i, 3) for i in (1, 2, 3)]  # deterministic


@pytest.mark.parametrize("index,count", [(0, 3), (4, 3), (1, 0)])
def test_shard_rejects_a_bad_index(repo, index, count):
    with pytest.raises(ValueError):
        ci_scope.shard(repo, index, count)


def test_cli_shard_prints_one_line_of_files(repo, capsys, monkeypatch):
    monkeypatch.chdir(repo)
    assert ci_scope.main(["--shard", "1/2"]) == 0
    assert capsys.readouterr().out.count("\n") == 1


@pytest.mark.parametrize("path,docker", [
    ("containment/nginx.conf", True), ("Dockerfile", True), ("src/voscus/pkg/alpha.py", False),
    ("README.md", False),
])
def test_docker_runs_only_for_container_related_changes(repo, path, docker):
    assert _scope(repo, path).docker is docker


def test_cli_prints_step_outputs(repo, capsys, monkeypatch):
    monkeypatch.chdir(repo)
    assert ci_scope.main(["src/voscus/pkg/alpha.py"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "level=scoped" and out[3].startswith("tests=tests/test_alpha.py")
