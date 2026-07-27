"""Argument analysis tests (S1): literal metachars, secrets, destructive commands."""

from __future__ import annotations

import pytest

from voscus.guarded_shell.arguments import assess_arguments, is_destructive_command
from voscus.guarded_shell.redaction import REDACTED, redact_output


def test_literal_metacharacters_not_redacted_and_no_nul():
    result = assess_arguments(("git", "grep", "a|b", "$HOME", "(x)"))
    assert result.has_nul is False
    assert result.redacted_argv == ("git", "grep", "a|b", "$HOME", "(x)")
    assert result.secret_indexes == ()


def test_nul_detected():
    assert assess_arguments(("x", "a\x00b")).has_nul is True


def test_secret_flag_value_redacted():
    result = assess_arguments(("tool", "--password", "hunter2"))
    assert 2 in result.secret_indexes
    assert result.redacted_argv[2] == REDACTED
    assert "hunter2" not in result.redacted_argv


def test_secret_key_value_redacted():
    result = assess_arguments(("tool", "--api-key=abc123"))
    assert 1 in result.secret_indexes


def test_url_extracted():
    result = assess_arguments(("curl", "https://example.com/path"))
    assert "https://example.com/path" in result.interpreted_urls


@pytest.mark.parametrize(
    ("exe", "args", "expected"),
    [
        ("rm", ("-rf", "/"), True),
        ("rm", ("-fr", "/"), True),
        ("mkfs", ("/dev/sda",), True),
        ("shutdown", ("now",), True),
        ("del", ("/s", "/q", "C:\\"), True),
        ("dd", ("of=/dev/sda",), True),
        ("git", ("status",), False),
        ("rm", ("file.txt",), False),
    ],
)
def test_destructive_classifier(exe, args, expected):
    assert is_destructive_command(exe, args) is expected


def test_output_redaction():
    text = "token=abcdefghijklmnopqrstuvwxyz012345 normal line"
    scrubbed = redact_output(text)
    assert "abcdefghijklmnopqrstuvwxyz012345" not in scrubbed
    assert REDACTED in scrubbed
