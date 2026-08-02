"""Static safety contract for the trusted disposable Git bootstrap."""

from pathlib import Path

from scripts import production_git_bootstrap as bootstrap


def test_bootstrap_is_fixed_and_never_accepts_a_token_or_remote_argument():
    source = Path(bootstrap.__file__).read_text(encoding="utf-8")
    assert bootstrap.REMOTE == (
        "https://github.com/mghouse17/voscus-production-agent-workflow-demo.git"
    )
    assert bootstrap.BRANCH == "codex/production-agent-workflow"
    assert "VOSCUS_BOOTSTRAP_MAIN_SHA" in source
    assert "VOSCUS_GIT_HTTPS_TOKEN_FILE" in source
    assert "token=" not in source
    assert "argparse" not in source


def test_bootstrap_uses_only_argv_git_and_noninteractive_askpass():
    source = Path(bootstrap.__file__).read_text(encoding="utf-8")
    assert "shell=True" not in source
    assert '"GIT_TERMINAL_PROMPT": "0"' in source
    assert '"GIT_ASKPASS"' in source
    assert '"ls-remote"' in source
    assert '"fetch"' in source
    assert '"checkout"' in source
