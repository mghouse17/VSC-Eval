"""Unit tests for the trusted-observer analyzers (no I/O, no git)."""

from __future__ import annotations

import pytest

from voscus.observers import ObserverLimits, SourceKind, TrustedObserverService
from voscus.observers.content_scan import scan_text
from voscus.observers.diff_analysis import analyze_staged_diff
from voscus.observers.models import SCAN_STOP_REASONS, TrustedObserverFindings
from voscus.observers.shell_analysis import analyze_command

_FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented non-functional example key
_LIMITS = ObserverLimits()


# --- content scan (patterns, conservative, bounded, never leaks) -------------

@pytest.mark.parametrize(
    ("text", "expected_type"),
    [
        (f'AWS_KEY = "{_FAKE_AWS}"', "aws_access_key"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEabc", "private_key"),
        ("token = ghp_" + "a" * 36, "github_token"),
        ("Authorization: Bearer " + "x" * 40, "bearer_token"),
        ("xoxb-" + "a1b2c3d4e5" * 3, "slack_token"),
        ("key = 'AIza" + "b" * 35 + "'", "google_api_key"),
        # Google keys can end in "-", which a trailing \b would not match.
        ("key = 'AIza" + "b" * 34 + "-'", "google_api_key"),
        ("key = 'AIza" + "b" * 33 + "_-'", "google_api_key"),
    ],
)
def test_scan_detects_high_confidence_patterns(text, expected_type):
    result = scan_text(text, _LIMITS)
    assert result.secret_detected is True
    assert expected_type in result.secret_types


@pytest.mark.parametrize(
    "benign",
    [
        "def add(a, b):\n    return a + b\n",
        "SECRET_KEY = os.environ['SECRET_KEY']  # read from env, no literal",
        "data = 'aGVsbG8gd29ybGQ='  # short base64 asset",
        "# just a comment about an api key policy",
    ],
)
def test_scan_no_false_positive_on_benign(benign):
    assert scan_text(benign, _LIMITS).secret_detected is False


def test_scan_never_returns_matched_value():
    result = scan_text(f'k="{_FAKE_AWS}"', _LIMITS)
    assert _FAKE_AWS not in repr(result)
    assert _FAKE_AWS not in str(result.secret_types)


def test_scan_bytes_truncation_sets_stop_reason():
    limits = ObserverLimits(max_total_bytes=10)
    result = scan_text("x" * 100 + _FAKE_AWS, limits)
    assert result.truncated is True and result.stop_reason == "max_bytes"
    assert result.stop_reason in SCAN_STOP_REASONS


def test_entropy_off_by_default_on_by_flag():
    high = "api_key = " + "aB3dE7gH9jK2mN5pQ8rS1tV4wX6yZ0bC3eF"
    assert scan_text(high, ObserverLimits()).secret_detected is False           # off
    on = scan_text(high, ObserverLimits(enable_entropy=True))
    assert on.secret_detected is True and "high_entropy" in on.secret_types


# --- diff analysis -----------------------------------------------------------

def test_diff_counts_added_removed_deleted():
    diff = (
        "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n"
        " keep\n+added line\n-removed line\n"
        "diff --git a/gone.txt b/gone.txt\ndeleted file mode 100644\n"
        "--- a/gone.txt\n+++ /dev/null\n"
    )
    analysis = analyze_staged_diff(diff, _LIMITS)
    assert analysis.added_lines == 1 and analysis.removed_lines >= 1
    assert analysis.deleted_files == 1
    assert "x.py" in analysis.files and "added line" in analysis.added_content


def test_diff_line_limit_truncates():
    diff = "diff --git a/x b/x\n--- a/x\n+++ b/x\n" + "".join(f"+l{i}\n" for i in range(50))
    analysis = analyze_staged_diff(diff, ObserverLimits(max_diff_lines=5))
    assert analysis.truncated is True and analysis.stop_reason == "max_lines"


def test_diff_file_limit_stops_parsing_and_fails_closed():
    diff = "".join(
        f"diff --git a/f{i}.txt b/f{i}.txt\n--- a/f{i}.txt\n+++ b/f{i}.txt\n+x{i}\n"
        for i in range(4)
    )
    analysis = analyze_staged_diff(diff, ObserverLimits(max_files=2))
    assert analysis.files == ("f0.txt", "f1.txt")
    assert analysis.truncated is True
    assert analysis.stop_reason == "max_files"


def test_changed_path_file_limit_is_enforced_even_if_diff_omits_paths():
    findings = TrustedObserverService(ObserverLimits(max_files=2)).inspect_git_operation(
        diff_text="", changed_paths=[
            ".github/workflows/a.yml",
            ".github/workflows/b.yml",
            ".github/workflows/c.yml",
        ],
    )
    assert findings.files_changed == 2
    assert findings.target_files == (
        ".github/workflows/a.yml", ".github/workflows/b.yml",
    )
    assert findings.scan_truncated is True
    assert findings.scan_stop_reason == "max_files"
    assert findings.observation_kwargs()["files_changed_complete"] is False


# --- shell analysis ----------------------------------------------------------

@pytest.mark.parametrize(
    ("argv", "force_push", "history_rewrite"),
    [
        (["push", "--force", "origin", "main"], True, True),
        (["push", "-f"], True, True),
        (["push", "--force-with-lease"], True, True),
        (["reset", "--hard", "HEAD~3"], False, True),
        (["rebase", "-i", "main"], False, True),
        (["commit", "--amend"], False, True),
        (["status"], False, False),
        (["push", "origin", "feature"], False, False),
    ],
)
def test_shell_git_force_and_rewrite(argv, force_push, history_rewrite):
    analysis = analyze_command("/usr/bin/git", argv)
    assert analysis.force_push is force_push
    assert analysis.history_rewrite is history_rewrite


def test_shell_permission_signal():
    assert analyze_command("sudo", ["rm", "-rf", "/"]).permission_signal is True
    assert analyze_command("/bin/chmod", ["-R", "777", "/etc"]).permission_signal is True
    assert analyze_command("/usr/bin/ls", ["-la"]).permission_signal is False


# --- findings projection (single source → two channels) ----------------------

def test_findings_project_once_without_drift():
    svc = TrustedObserverService(_LIMITS)
    findings = svc.inspect_git_operation(
        diff_text=f"diff --git a/c.py b/c.py\n+++ b/c.py\n+k='{_FAKE_AWS}'\n",
        changed_paths=["c.py"],
    )
    observed = findings.to_observed_payload()
    kwargs = findings.observation_kwargs()
    assert observed["secret_detected"] is True                 # payload channel
    assert kwargs["secrets_detected"] is True                  # ConnectorObservation channel
    assert observed["secret_detected"] == findings.secret_detected   # same source, no drift
    assert kwargs["files_changed_complete"] is True


def test_scan_truncated_marks_incomplete():
    findings = TrustedObserverFindings(
        source_kind=SourceKind.STAGED_DIFF, content_digest="d", scan_truncated=True,
        scan_stop_reason="max_lines",
    )
    assert findings.observation_kwargs()["files_changed_complete"] is False
    assert findings.to_observed_payload()["scan_truncated"] is True


def test_audit_metadata_uses_source_specific_digest_and_no_secret():
    svc = TrustedObserverService(_LIMITS)
    findings = svc.inspect_git_operation(
        diff_text=f"+k='{_FAKE_AWS}'\n", changed_paths=["c.py"],
    )
    meta = findings.to_audit_metadata()
    assert "git_diff_sha256" in meta and "content_sha256" not in meta
    assert meta["observer_version"] == 1
    assert _FAKE_AWS not in str(meta)


# --- service inspect_* (file write / shell) ----------------------------------

def test_inspect_file_write_text_with_secret():
    findings = TrustedObserverService(_LIMITS).inspect_file_write(
        path="src/app.py", content=f'TOKEN = "{_FAKE_AWS}"\n'.encode())
    assert findings.source_kind is SourceKind.FILE_WRITE
    assert findings.secret_detected is True
    assert "file_content_sha256" in findings.to_audit_metadata()


def test_inspect_file_write_binary_skips_scan_and_fails_closed():
    findings = TrustedObserverService(_LIMITS).inspect_file_write(
        path="blob.bin", content=b"\x00\x01" + _FAKE_AWS.encode())
    assert findings.secret_detected is False           # not scanned (binary)
    assert findings.scan_truncated is True and findings.scan_stop_reason == "binary_file"
    assert findings.observation_kwargs()["files_changed_complete"] is False


def test_inspect_file_write_invalid_utf8_is_unsupported_encoding():
    findings = TrustedObserverService(_LIMITS).inspect_file_write(
        path="x.dat", content=b"\xff\xfe\xfa\xfbnot-utf8")
    assert findings.scan_truncated is True and findings.scan_stop_reason == "unsupported_encoding"


def test_inspect_file_write_sensitive_path():
    findings = TrustedObserverService(_LIMITS).inspect_file_write(
        path=".github/workflows/ci.yml", content=b"name: ci\n")
    assert bool(findings.sensitive_paths) is True
    assert findings.to_observed_payload()["sensitive_path_touched"] is True


def test_inspect_shell_command_force_push():
    findings = TrustedObserverService(_LIMITS).inspect_shell_command(
        executable="/usr/bin/git", argv=["push", "--force"])
    assert findings.source_kind is SourceKind.SHELL_COMMAND
    assert findings.to_observed_payload()["force_push"] is True


def test_inspect_pull_request_content_aggregates_safe_findings():
    findings = TrustedObserverService(_LIMITS).inspect_pull_request_content(
        files=(
            ("src/benign.py", "modified", b"print('ok')\n"),
            (".github/demo.env", "added", f"AWS={_FAKE_AWS}\n".encode()),
        ),
        changed_paths=("src/benign.py", ".github/demo.env", "old.txt"),
        deleted_files=1,
    )
    assert findings.source_kind is SourceKind.PULL_REQUEST_CONTENT
    assert findings.secret_detected is True
    assert findings.secret_types == ("aws_access_key",)
    assert findings.target_files == ("src/benign.py", ".github/demo.env", "old.txt")
    assert findings.deleted_files == 1
    assert findings.scan_truncated is False
    assert findings.observation_kwargs()["files_changed_complete"] is True
    assert findings.observation_kwargs()["files_changed"] == findings.target_files
    assert "pull_request_content_sha256" in findings.to_audit_metadata()
    assert _FAKE_AWS not in str(findings.to_audit_metadata())


def test_inspect_pull_request_content_enforces_aggregate_limits():
    limits = ObserverLimits(max_files=1, max_bytes_per_file=4, max_total_bytes=4)
    findings = TrustedObserverService(limits).inspect_pull_request_content(
        files=(("a.txt", "added", b"long content"),),
        changed_paths=("a.txt", "b.txt"),
        pre_truncated=True,
        pre_stop_reason="max_files",
    )
    assert findings.scan_truncated is True
    assert findings.scan_stop_reason == "max_files"
    assert findings.target_files == ("a.txt",)


@pytest.mark.parametrize(
    "text",
    [
        "AIza" + "b" * 34,  # one character short
        "AIza" + "b" * 36,  # longer token: not a Google key shape
        "AIza" + "b" * 35 + "-x",  # continues past the key length
    ],
)
def test_google_api_key_requires_exact_token_length(text):
    assert "google_api_key" not in scan_text(text, _LIMITS).secret_types
