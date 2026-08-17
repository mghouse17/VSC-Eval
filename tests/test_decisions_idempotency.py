"""/decisions idempotency and payload safety (audit P1-04 + payload persistence).

The audit reproduced two defects here:

* the SDK attached ``Idempotency-Key`` and the route ignored it, so two
  identical requests produced ``statuses=200,200`` and ``persisted_decisions=2``;
* the caller payload was persisted into the action row and the audit metadata
  before any complete content policy, including on BLOCK.
"""

from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config

_AGENT_ID = "test-agent"
_API_KEY = "test-key"


@pytest.fixture(name="app")
def _app(tmp_path):
    class _Config(Config):  # pylint: disable=too-few-public-methods
        VOSCUS_DB_PATH = str(tmp_path / "decisions.db")
        VOSCUS_AGENT_KEYS = {_API_KEY: _AGENT_ID}
        VOSCUS_ADMIN_KEY = "admin-key"

    application = create_app(_Config)
    yield application
    application.config["VOSCUS_DB_SERVICE"].close()


@pytest.fixture(name="client")
def _client(app):
    return app.test_client()


def _payload(**overrides):
    action = make_action_dict(agent_id=_AGENT_ID, **overrides)
    action.pop("id", None)
    action.pop("timestamp", None)
    return {"action": action}


_AUTO_KEY = object()


def _post(client, body, *, key=_AUTO_KEY, headers=None):
    hdrs = {"Authorization": f"Bearer {_API_KEY}"}
    if key is _AUTO_KEY:
        key = f"idem-{uuid.uuid4()}"
    if key is not None:
        hdrs["Idempotency-Key"] = key
    hdrs.update(headers or {})
    return client.post("/decisions", json=body, headers=hdrs)


def _decision_count(app) -> int:
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    return conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]


def _ledger_rows(app) -> list[dict]:
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    conn.row_factory = __import__("sqlite3").Row
    return [dict(r) for r in conn.execute("SELECT * FROM operation_ledger")]


# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------


def test_request_without_a_key_is_rejected(client, app):
    response = _post(client, _payload(), key=None)
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "idempotency_key_required"
    assert _decision_count(app) == 0
    assert _ledger_rows(app) == []


def test_duplicate_decision_idempotency_key_persists_one_decision(client, app):
    """The audit's exact probe: same request, same key, twice."""
    body = _payload()
    first = _post(client, body, key="idem-1")
    second = _post(client, body, key="idem-1")

    assert first.status_code == 200
    assert second.status_code == 200
    assert _decision_count(app) == 1, "a retry must not create a second decision"


def test_replay_returns_the_original_decision_identifiers(client):
    body = _payload()
    first = _post(client, body, key="idem-2").get_json()
    second = _post(client, body, key="idem-2").get_json()

    assert second["action_id"] == first["action_id"]
    assert second["decision_id"] == first["decision_id"]
    assert second["decision"] == first["decision"]
    assert second["idempotent_replay"] is True


def test_replay_carries_its_own_request_id(client):
    body = _payload()
    first = _post(client, body, key="idem-3",
                  headers={"X-Request-ID": "req-aaaaaaaa"}).get_json()
    second = _post(client, body, key="idem-3",
                   headers={"X-Request-ID": "req-bbbbbbbb"}).get_json()
    assert first["request_id"] != second["request_id"]
    assert second["request_id"] == "req-bbbbbbbb"


def test_same_key_different_payload_conflicts(client, app):
    _post(client, _payload(), key="idem-4")
    conflicting = _payload(target_resource="repo:org/DIFFERENT")
    response = _post(client, conflicting, key="idem-4")

    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "idempotency_key_conflict"
    assert _decision_count(app) == 1


def test_different_keys_create_distinct_decisions(client, app):
    body = _payload()
    assert _post(client, body, key="key-a").status_code == 200
    assert _post(client, body, key="key-b").status_code == 200
    assert _decision_count(app) == 2


def test_ledger_row_terminates_at_responded_with_the_policy_outcome(client, app):
    _post(client, _payload(), key="idem-5")
    rows = _ledger_rows(app)
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "responded"
    assert row["policy_outcome"] in {"ALLOW", "WARN", "ESCALATE", "BLOCK"}
    assert row["operation"] == "POST /decisions"
    assert row["principal_id"] == _AGENT_ID
    assert row["project_id"] == "__default__"
    # Terminal rows own nothing.
    assert row["lease_owner"] is None


def test_blocked_decision_is_a_successful_request(client, app):
    """A returned BLOCK is a completed request, not a failure.

    Processing state and policy outcome are separate dimensions, so BLOCK
    terminates at `responded` and replays like any other answer.
    """
    body = _payload(
        action_type="data_mutate",
        execution_scope="organization",
        context={"goal": "delete", "plan": None, "environment": "production"},
        reversibility={"is_reversible": False, "difficulty": "irreversible",
                       "time_estimate": None},
    )
    first = _post(client, body, key="idem-block")
    assert first.status_code == 200
    outcome = first.get_json()["decision"]

    rows = _ledger_rows(app)
    assert rows[0]["status"] == "responded"
    assert rows[0]["policy_outcome"] == outcome

    replay = _post(client, body, key="idem-block")
    assert replay.status_code == 200
    assert replay.get_json()["decision"] == outcome


@pytest.mark.parametrize("key", ["", "   "])
def test_blank_idempotency_key_rejected(client, key):
    response = _post(client, _payload(), key=key)
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "idempotency_key_required"


def test_oversized_idempotency_key_rejected(client):
    response = _post(client, _payload(), key="x" * 257)
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_idempotency_key"


def test_stored_envelope_contains_no_request_id(app, client):
    """The envelope must not echo a per-attempt id into every future replay."""
    _post(client, _payload(), key="idem-6")
    envelope = json.loads(_ledger_rows(app)[0]["outcome_envelope_json"])
    assert "request_id" not in envelope["result"]


def test_decision_and_ledger_finalization_are_one_atomic_transaction(client, app):
    """A terminal-ledger failure rolls back action and decision persistence."""
    from voscus.routes import decisions as decisions_route  # noqa: PLC0415

    real_transition = decisions_route.ledger_transition
    calls = 0

    def fail_terminal_transition(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated ledger write outage")
        return real_transition(*args, **kwargs)

    with patch.object(decisions_route, "ledger_transition", fail_terminal_transition):
        response = _post(client, _payload(), key="idem-atomic-failure")

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "persistence_unavailable"
    assert _decision_count(app) == 0
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    row = _ledger_rows(app)[0]
    assert row["status"] == "claimed"
    assert row["lease_owner"] is None
    assert row["action_id"] is None
    assert row["decision_id"] is None


# ---------------------------------------------------------------------------
# Payload safety
# ---------------------------------------------------------------------------

# A syntactically valid but non-functional AWS-shaped key. Never a real secret.
_FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def test_payload_with_credential_material_rejected_before_persistence(client, app):
    body = _payload(payload={"note": f"aws_access_key_id={_FAKE_AWS_KEY}"})
    response = _post(client, body)

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "payload_contains_credential_material"
    # Nothing was persisted: no action, no decision.
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0


def test_secret_marker_absent_from_persisted_records(client, app):
    """The rejection itself must not persist the credential."""
    body = _payload(payload={"note": f"aws_access_key_id={_FAKE_AWS_KEY}"})
    _post(client, body)

    conn = app.config["VOSCUS_DB_SERVICE"].connection
    for table, column in (
        ("audit_log", "metadata_json"),
        ("actions", "payload_json"),
    ):
        rows = conn.execute(f"SELECT {column} FROM {table}").fetchall()  # nosec B608
        for (value,) in rows:
            assert _FAKE_AWS_KEY not in (value or "")


def test_payload_rejection_is_audited_with_types_only(client, app):
    body = _payload(payload={"note": f"aws_access_key_id={_FAKE_AWS_KEY}"})
    _post(client, body)

    conn = app.config["VOSCUS_DB_SERVICE"].connection
    row = conn.execute(
        "SELECT action_id, metadata_json FROM audit_log "
        "WHERE event_type = 'payload_rejected_unsafe'"
    ).fetchone()
    assert row is not None
    # No action exists by design: the point is that nothing was persisted.
    assert row[0] is None
    metadata = json.loads(row[1])
    assert metadata["rejection_code"] == "payload_contains_credential_material"
    assert metadata["secret_types"]  # the TYPE is recorded
    assert _FAKE_AWS_KEY not in row[1]


def test_benign_payload_is_accepted(client, app):
    response = _post(client, _payload(payload={"note": "nothing sensitive here"}))
    assert response.status_code == 200
    assert _decision_count(app) == 1


def test_gate_does_not_preempt_the_engine_for_an_unscannably_large_payload(
    client, app
):
    """A payload too large for the engine to scan must still get a DECISION.

    The engine fails closed on such a payload with a stable
    payload_scan_stop_reason — a persisted, audited governance outcome (see
    tests/test_payload_scan_truncation.py, which pins the BLOCK under a policy
    carrying a payload_contains_regex rule). This gate must not replace that
    with a bare 400, so the request completes and the decision is recorded.
    """
    body = _payload(payload={f"k{i}": "safe" for i in range(10_001)})
    response = _post(client, body)
    assert response.status_code == 200
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1


def test_gate_rejects_a_payload_it_cannot_serialize():
    """Fails closed: something unexaminable must not be stored."""
    from voscus.payload_safety import assess_payload_safety  # noqa: PLC0415

    class _Unrenderable:  # pylint: disable=too-few-public-methods
        def __str__(self):
            raise RuntimeError("cannot render")

        __repr__ = __str__

    verdict = assess_payload_safety({"x": _Unrenderable()})
    assert verdict.safe is False
    assert verdict.code == "payload_not_inspectable"


def test_rejected_payload_does_not_consume_the_idempotency_key(client, app):
    """Safety runs before the claim, so a fixed request can be resubmitted."""
    unsafe = _payload(payload={"note": f"aws_access_key_id={_FAKE_AWS_KEY}"})
    assert _post(client, unsafe, key="idem-7").status_code == 400
    assert _ledger_rows(app) == []

    fixed = _payload(payload={"note": "credential removed"})
    assert _post(client, fixed, key="idem-7").status_code == 200
