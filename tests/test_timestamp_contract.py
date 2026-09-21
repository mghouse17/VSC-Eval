"""One timestamp contract: UTC instants, one wire form, server-generated.

**The wire form is ISO 8601 with an explicit ``+00:00``.** That was already what
every ``isoformat()`` call site produced and no surface emitted ``Z`` -- but it
was a convention observed by ~57 independent call sites rather than a rule, and
the surfaces that did *not* go through a domain object disagreed. ``GET
/approvals`` returned ``requested_at`` straight off the row, and because
``escalations.created_at`` is written by SQLite's ``DEFAULT CURRENT_TIMESTAMP``
that value was ``'2026-01-01 12:00:00'`` -- space separated, and carrying **no
offset at all**, so a client had to guess the zone. ``format_utc`` is now the one
serializer and these tests hold every surface to it.

**Storage is not rewritten.** Normalization happens on the way out. Several
queries order by ``created_at`` lexically, so changing what is stored would make
new rows sort against old ones by punctuation rather than by time -- the same
trap the operation ledger avoids by using one internally consistent format
throughout. Output normalization gives callers a single form without disturbing
any stored ordering.

**Scope.** The contract governs domain and API timestamps. ``operation_ledger``
is deliberately excluded and is pinned as excluded below, because it is a closed
subsystem whose defaults, touch trigger, formatter and parser all agree on
``'%Y-%m-%d %H:%M:%S'``.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from tests.approvals_support import ADMIN_KEY
from tests.factories import make_action_dict
from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus.domain_model.common import DomainModelError, format_utc

# A timestamp on the wire: ISO 8601, always closing with an explicit +00:00.
CANONICAL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?\+00:00$")

_TIMESTAMP_KEYS = (
    "started_at", "completed_at", "ended_at", "created_at", "updated_at",
    "last_activity_at", "requested_at", "responded_at", "expires_at",
    "resolved_at", "timestamp", "archived_at",
)


class StampConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    # GET /approvals is cursor-only, so the signing key is required.
    VOSCUS_CURSOR_SIGNING_KEY = "test-cursor-signing-key-32-bytes!"
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}


def _headers(operation_key: str):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": "stamp",
        "Idempotency-Key": operation_key,
    }


def _admin():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


def _app():
    app = create_app(StampConfig)
    provision_for_app(app, project_key="stamp", agent_ids=("agent-1",))
    return app


def _every_timestamp(payload, *, path="$"):
    """Yield (json_path, value) for every timestamp-shaped key, at any depth."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            where = f"{path}.{key}"
            if key in _TIMESTAMP_KEYS and isinstance(value, str):
                yield where, value
            else:
                yield from _every_timestamp(value, path=where)
    elif isinstance(payload, list):
        for index, item in enumerate(payload):
            yield from _every_timestamp(item, path=f"{path}[{index}]")


def _exercise_every_surface(client, conn):
    """Drive each response surface once and return (label, body) for each."""
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s"),
    )
    session_id = session.get_json()["session_id"]
    run = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work"}, headers=_headers("r"),
    )
    run_id = run.get_json()["run_id"]
    client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1",
                                         action_type="permission_grant",
                                         target_system="cloud"),
              "session_id": session_id, "run_id": run_id},
        headers=_headers("esc"),
    )
    approval_id = conn.execute(
        "SELECT escalation_id FROM escalations LIMIT 1"
    ).fetchone()[0]
    project_id = conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = 'stamp'"
    ).fetchone()[0]
    ended = client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("end-run"),
    )
    return [
        ("POST /sessions", session),
        ("POST /sessions/{id}/runs", run),
        ("GET /sessions/{id}", client.get(f"/sessions/{session_id}", headers=_headers("gs"))),
        ("GET /runs/{id}", client.get(f"/runs/{run_id}", headers=_headers("gr"))),
        ("PATCH /runs/{id}", ended),
        ("GET /projects", client.get("/projects", headers=_admin())),
        ("GET /projects/{id}", client.get(f"/projects/{project_id}", headers=_admin())),
        ("GET /projects/{id}/sessions",
         client.get(f"/projects/{project_id}/sessions", headers=_admin())),
        ("GET /approvals", client.get("/approvals", headers=_admin())),
        ("GET /approvals/{id}", client.get(f"/approvals/{approval_id}", headers=_admin())),
    ]


def test_every_response_surface_serializes_one_canonical_form():
    """The sweep. Not just the lifecycle routes -- Projects, Approvals and the
    operator list paths that hand back raw row strings are exactly where the
    convention used to break."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    checked = 0
    for label, response in _exercise_every_surface(client, conn):
        assert response.status_code in (200, 201), (label, response.get_json())
        for where, value in _every_timestamp(response.get_json()):
            checked += 1
            assert CANONICAL.match(value), f"{label} {where} = {value!r} is not +00:00"
            assert "Z" not in value, f"{label} {where} emits Z; +00:00 is the one form"
            assert " " not in value, f"{label} {where} is space-separated, not ISO"
    assert checked >= 10, f"the sweep must actually inspect timestamps, saw {checked}"


def test_a_legacy_space_form_row_is_normalized_on_output_and_left_alone_on_disk():
    """The concrete case: escalations.created_at is written by SQLite's default,
    so it is stored without an offset. The response must still be canonical, and
    the stored bytes must not change -- several queries order that column
    lexically, so rewriting storage would corrupt their ordering."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s"),
    ).get_json()["session_id"]
    run_id = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work"}, headers=_headers("r"),
    ).get_json()["run_id"]
    client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1",
                                         action_type="permission_grant",
                                         target_system="cloud"),
              "session_id": session_id, "run_id": run_id},
        headers=_headers("esc"),
    )

    stored = conn.execute("SELECT created_at FROM escalations LIMIT 1").fetchone()[0]
    assert " " in stored and "+00:00" not in stored, (
        "precondition: this column is written by DEFAULT CURRENT_TIMESTAMP"
    )

    served = client.get("/approvals", headers=_admin()).get_json()["approvals"][0]
    assert CANONICAL.match(served["requested_at"]), served["requested_at"]

    assert conn.execute(
        "SELECT created_at FROM escalations LIMIT 1"
    ).fetchone()[0] == stored, "output normalization must not rewrite storage"


# --- the serializer itself ---------------------------------------------------

@pytest.mark.parametrize(
    "value,expected",
    [
        ("2026-01-01T12:00:00+00:00", "2026-01-01T12:00:00+00:00"),
        ("2026-01-01T12:00:00Z", "2026-01-01T12:00:00+00:00"),
        ("2026-01-01 12:00:00", "2026-01-01T12:00:00+00:00"),
        ("2026-01-01T12:00:00", "2026-01-01T12:00:00+00:00"),
        (datetime(2026, 1, 1, 12, tzinfo=UTC), "2026-01-01T12:00:00+00:00"),
        (datetime(2026, 1, 1, 12), "2026-01-01T12:00:00+00:00"),
        # Genuinely non-zero offsets. Every case above is ALREADY UTC, so a
        # helper that merely relabelled its input would satisfy all of them --
        # which is exactly how this shipped returning '2026-01-01T07:00:00-05:00'
        # unchanged. These are the cases that make the conversion observable.
        ("2026-01-01T07:00:00-05:00", "2026-01-01T12:00:00+00:00"),
        ("2026-01-01T20:00:00+08:00", "2026-01-01T12:00:00+00:00"),
        # A half-hour zone, so an implementation that converted whole hours only
        # would land on 12:30 or 11:30 rather than 12:00.
        ("2026-01-01T17:30:00+05:30", "2026-01-01T12:00:00+00:00"),
        (datetime(2026, 1, 1, 7, tzinfo=timezone(timedelta(hours=-5))),
         "2026-01-01T12:00:00+00:00"),
        (None, None),
    ],
    ids=["offset", "zulu", "space", "naive-iso", "aware-dt", "naive-dt",
         "minus-0500", "plus-0800", "plus-0530-half-hour", "aware-dt-non-utc", "none"],
)
def test_format_utc_accepts_every_stored_shape(value, expected):
    """A naive value is read as UTC, never as local time -- a machine in
    Toronto and one in Berlin must serve the same instant for the same row --
    and an aware value is *converted* to UTC rather than echoed on its own
    offset."""
    assert format_utc(value) == expected


def test_format_utc_moves_the_spelling_never_the_instant():
    """Conversion must be a change of representation, not of meaning.

    Every spelling below names one instant. They must all serialize identically,
    and that shared value must parse back to the same moment they started at.
    """
    spellings = [
        "2026-01-01T12:00:00+00:00",
        "2026-01-01T12:00:00Z",
        "2026-01-01 12:00:00",
        "2026-01-01T07:00:00-05:00",
        "2026-01-01T20:00:00+08:00",
        "2026-01-01T17:30:00+05:30",
    ]
    serialized = {format_utc(value) for value in spellings}
    assert len(serialized) == 1, f"one instant must have one canonical form: {serialized}"

    canonical = serialized.pop()
    assert datetime.fromisoformat(canonical) == datetime(2026, 1, 1, 12, tzinfo=UTC), (
        "the canonical form must name the instant the inputs named, not a shifted one"
    )


@pytest.mark.parametrize("value", ["", "not-a-time", "2026-13-45", "12:00:00Z", "0"])
def test_format_utc_rejects_malformed_values_deterministically(value):
    with pytest.raises(DomainModelError):
        format_utc(value)


# --- generation authority ----------------------------------------------------

def test_a_caller_cannot_supply_a_lifecycle_timestamp():
    """Timestamps are server-generated. A caller-sent started_at is refused as an
    unknown field rather than quietly recorded as truth."""
    app = _app()
    client = app.test_client()
    session_id = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s"),
    ).get_json()["session_id"]
    forged = client.post(
        f"/sessions/{session_id}/runs",
        json={"objective": "work", "started_at": "1999-01-01T00:00:00+00:00"},
        headers=_headers("forge"),
    )
    assert forged.status_code == 400, forged.get_json()
    assert forged.get_json()["error"]["code"] == "invalid_request"


def test_a_run_start_is_close_to_now_not_to_anything_the_caller_said():
    app = _app()
    client = app.test_client()
    session_id = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s"),
    ).get_json()["session_id"]
    before = datetime.now(UTC)
    body = client.post(
        f"/sessions/{session_id}/runs",
        json={"objective": "work", "metadata": {"started_at": "1999-01-01T00:00:00+00:00"}},
        headers=_headers("r"),
    ).get_json()
    started = datetime.fromisoformat(body["started_at"])
    assert before - timedelta(seconds=5) <= started <= datetime.now(UTC) + timedelta(seconds=5)


# --- ordering and terminal immutability -------------------------------------

def _open_run(client):
    session_id = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s-imm"),
    ).get_json()["session_id"]
    run_id = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work"},
        headers=_headers("r-imm"),
    ).get_json()["run_id"]
    return session_id, run_id


@pytest.mark.parametrize("direction", ["forward", "backward", "removed"])
def test_a_run_start_cannot_move(direction):
    """Forward, backward, or away -- a read model that windows by start needs
    all three refused, not just the obvious one."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session_id, run_id = _open_run(client)
    original = conn.execute(
        "SELECT started_at FROM runs WHERE run_id = ?", (run_id,)
    ).fetchone()[0]
    new_value = {
        "forward": "2099-01-01T00:00:00+00:00",
        "backward": "2000-01-01T00:00:00+00:00",
        "removed": None,
    }[direction]

    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                "UPDATE runs SET started_at = ? WHERE run_id = ?", (new_value, run_id),
            )
    assert conn.execute(
        "SELECT started_at FROM runs WHERE run_id = ?", (run_id,)
    ).fetchone()[0] == original


def test_a_session_start_cannot_move():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id, _run_id = _open_run(client)
    original = conn.execute(
        "SELECT started_at FROM sessions WHERE session_id = ?", (session_id,)
    ).fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                "UPDATE sessions SET started_at = ? WHERE session_id = ?",
                ("2000-01-01T00:00:00+00:00", session_id),
            )
    assert conn.execute(
        "SELECT started_at FROM sessions WHERE session_id = ?", (session_id,)
    ).fetchone()[0] == original


def test_a_terminal_timestamp_is_written_once():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session_id, run_id = _open_run(client)
    assert client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("end"),
    ).status_code == 200
    settled = conn.execute(
        "SELECT completed_at FROM runs WHERE run_id = ?", (run_id,)
    ).fetchone()[0]

    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                "UPDATE runs SET completed_at = ? WHERE run_id = ?",
                ("2099-01-01T00:00:00+00:00", run_id),
            )
    assert conn.execute(
        "SELECT completed_at FROM runs WHERE run_id = ?", (run_id,)
    ).fetchone()[0] == settled


def test_a_terminal_timestamp_may_not_precede_the_start():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session_id, run_id = _open_run(client)
    with pytest.raises(sqlite3.IntegrityError, match="at or after"):
        with conn:
            conn.execute(
                "UPDATE runs SET status = 'succeeded', completed_at = ? WHERE run_id = ?",
                ("2000-01-01T00:00:00+00:00", run_id),
            )


def test_the_ordering_guard_catches_a_violation_that_text_comparison_misses():
    """The case that makes `datetime()` load-bearing rather than decorative.

    A legacy Run carries a space-separated start (`... 14:00:00`); the completion
    offered is an ISO instant an hour EARLIER (`...T13:00:00+00:00`). Compared as
    text the completion looks larger, because 'T' (0x54) sorts after ' ' (0x20),
    so a lexical guard waves through a Run that finished before it began.
    Compared as instants it is refused.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id, _run_id = _open_run(client)
    project_id = conn.execute(
        "SELECT project_id FROM sessions WHERE session_id = ?", (session_id,)
    ).fetchone()[0]

    legacy_start = "2026-08-28 14:00:00"        # space form, no offset
    earlier_finish = "2026-08-28T13:00:00+00:00"  # an hour BEFORE the start
    assert legacy_start < earlier_finish, (
        "precondition: as text the earlier finish sorts ABOVE the start, so a "
        "lexical guard would accept it"
    )

    with conn:
        conn.execute(
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by, started_at) VALUES ('legacy-run', ?, ?, 'agent_task', "
            "'running', 'phase-1', ?)",
            (project_id, session_id, legacy_start),
        )

    with pytest.raises(sqlite3.IntegrityError, match="at or after"):
        with conn:
            conn.execute(
                "UPDATE runs SET status = 'succeeded', completed_at = ? "
                "WHERE run_id = 'legacy-run'",
                (earlier_finish,),
            )


@pytest.mark.parametrize(
    "status,completed_at,why",
    [
        ("succeeded", None, "terminal status with no completion time"),
        ("running", "2099-01-01T00:00:00+00:00", "live status carrying a completion time"),
    ],
)
def test_terminal_status_and_terminal_timestamp_must_agree(status, completed_at, why):
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session_id, run_id = _open_run(client)
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                "UPDATE runs SET status = ?, completed_at = ? WHERE run_id = ?",
                (status, completed_at, run_id),
            )


def test_updated_at_does_not_move_for_a_replay():
    """`updated_at` marks a durable mutation. A replay produces no new record, so
    it must leave the row exactly as it was."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session_id, run_id = _open_run(client)
    assert client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("end-once"),
    ).status_code == 200
    row = tuple(conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone())

    assert client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("end-once"),
    ).status_code == 200
    assert tuple(
        conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    ) == row, "an exact replay must not touch a single column"


# --- scope: the operation ledger is deliberately outside this contract -------

_SRC = Path(__file__).resolve().parents[1] / "src" / "voscus"


def test_the_operation_ledger_keeps_its_own_internally_consistent_format():
    """Not an oversight, and not to be "fixed" piecemeal.

    The ledger's defaults, its touch trigger, and both `_format_ts` and
    `_parse_ts` all use '%Y-%m-%d %H:%M:%S', and its queries order that column
    lexically. Converting only one of those -- the trigger, say -- would create
    the mixed-format ordering defect the whole arrangement currently avoids, and
    would make `_parse_ts` raise on the next read. Changing it is a coordinated
    migration, so this test exists to make a piecemeal change fail loudly.
    """
    ledger = (_SRC / "db" / "operation_ledger.py").read_text(encoding="utf-8")
    assert '_TS_FORMAT = "%Y-%m-%d %H:%M:%S"' in ledger
    assert "strftime(_TS_FORMAT)" in ledger and "strptime(value, _TS_FORMAT)" in ledger

    migration = (_SRC / "db" / "migrations" / "017_operation_ledger.sql").read_text(
        encoding="utf-8"
    )
    assert "SET updated_at = CURRENT_TIMESTAMP" in migration

    columns = "principal_id, project_id, operation, idempotency_key"
    assert columns in ledger
    assert "created_at" not in ledger.split("_COLUMNS = (")[1].split(")")[0], (
        "the ledger INSERT must keep omitting created_at/updated_at so its "
        "space-form defaults fire; naming them would mix two formats in one column"
    )


def test_no_migration_trigger_writes_a_bare_current_timestamp_into_a_domain_table():
    """The source-contract half of the scope claim.

    Trigger bodies are writers too, and a `SET x = CURRENT_TIMESTAMP` inside one
    is invisible to any review of application INSERT statements. The ledger's own
    trigger is the single sanctioned exception.
    """
    offenders = []
    for path in sorted((_SRC / "db" / "migrations").glob("*.sql")):
        text = path.read_text(encoding="utf-8")
        if "SET updated_at = CURRENT_TIMESTAMP" not in text:
            continue
        if path.name == "017_operation_ledger.sql":
            continue  # the documented, self-consistent subsystem
        offenders.append(path.name)
    assert not offenders, (
        f"these migrations write CURRENT_TIMESTAMP from a trigger: {offenders}. "
        "Domain timestamps are written explicitly by their service."
    )


def test_no_api_facing_serializer_bypasses_the_shared_helper():
    """Consistency has to be structural, not a convention 57 call sites keep.

    A response that builds its timestamp with a bare ``.isoformat()`` is correct
    only for as long as the value it was handed already happens to be UTC --
    which is exactly how ``GET /approvals`` came to emit an offset-less string
    and how ``format_utc`` itself once returned ``-05:00`` unchanged. Every
    serializer therefore goes through the one helper, and this test fails the
    moment a new one does not.

    ``common.py`` is the single exception: it *is* the helper, and the one
    ``.isoformat()`` in the codebase belongs there, applied to an
    already-converted instant.
    """
    roots = [
        _SRC / "routes",
        _SRC / "approvals",
        _SRC / "domain_model",
    ]
    allowed = {_SRC / "domain_model" / "common.py"}

    offenders = []
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            if path in allowed:
                continue
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if ".isoformat()" in line and not line.lstrip().startswith("#"):
                    offenders.append(f"{path.relative_to(_SRC)}:{number}: {line.strip()}")

    assert not offenders, (
        "these serialize a timestamp without format_utc, so their output is "
        "canonical only by luck:\n  " + "\n  ".join(offenders)
    )


def test_the_one_isoformat_left_is_inside_the_helper_and_is_converted():
    """Guards the exception above: `common.py` may keep its `.isoformat()`, but
    only applied to a value already moved to UTC. Dropping the conversion is the
    original defect, and it would leave this file looking untouched."""
    source = (_SRC / "domain_model" / "common.py").read_text(encoding="utf-8")
    assert "return parsed.astimezone(UTC).isoformat()" in source, (
        "format_utc must convert to UTC before serializing, not merely relabel"
    )
    assert source.count(".isoformat()") == 1, (
        "common.py should contain exactly one serialization point"
    )
