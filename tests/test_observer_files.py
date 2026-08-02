"""Golden test: file-write bytes are scanned before the write (guarded_files)."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.agent_runtime import ExecutionBlockedError
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.agent_runtime_support import CONTEXT, event_types, fs_connector, make_runtime, new_conn

_FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"


def _write(path: str, content: str) -> FilesystemActionRequest:
    return FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path=path, content=content
    )


def test_write_with_credential_blocks_before_writing(tmp_path: Path):
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    connector = fs_connector(tmp_path)

    with pytest.raises(ExecutionBlockedError):
        runtime.execute(
            connector, _write("app.py", f'KEY = "{_FAKE_AWS}"\n'), CONTEXT,
            operation_key="observer-secret-write",
        )

    # the file was never written (scanned before execution) and no execution ran.
    assert not (tmp_path / "app.py").exists()
    assert "execution_recorded" not in event_types(conn)
    conn.commit()
    blob = "\n".join(
        r[0] or "" for r in conn.execute("SELECT metadata_json FROM audit_log").fetchall()
    )
    assert _FAKE_AWS not in blob


def test_benign_write_executes(tmp_path: Path):
    conn = new_conn()
    runtime, _db, _ex = make_runtime(conn)
    result = runtime.execute(
        fs_connector(tmp_path), _write("ok.py", "print(1)\n"), CONTEXT,
        operation_key="observer-safe-write",
    )
    assert result.decision in {"ALLOW", "WARN"}
    assert (tmp_path / "ok.py").read_text() == "print(1)\n"
