"""What the SDK puts on the wire for a Run, and what it refuses to invent.

Three claims, each easy to get subtly wrong:

**The SDK owns `voscus.sdk_version`.** Over HTTP that can only mean one thing —
every request *this client* issues carries the real package version, overwriting
anything the caller put in that key. The server cannot verify the value and does
not try; it records attested provenance and never uses it for a decision.

**The SDK invents nothing else.** No framework detection (there is no adapter
here that would know), and no environment sniffing — no env vars, no paths, no
cloud metadata. Absent means "not recorded".

**Reading is tolerant.** A reserved PENDING Run has no `started_at`, and the
model used to reject that outright, making historical records unreadable through
the SDK entirely.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from voscus_sdk import VoscusClient
from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta
from voscus_sdk.models.runs import Run, RunStatus
from voscus_sdk.models.sessions import Session
from voscus_sdk.resources.runs import _SDK_VERSION_KEY, RunsResource
from voscus_sdk.version import __version__

SESSION_ID = "01a0369e-a164-7b22-9e06-962b736ef834"
RUN_ID = "01a0369e-a16a-7240-97f0-97fdc393bab2"


def _meta() -> ResponseMeta:
    return ResponseMeta(request_id="r", idempotency_key=None, status_code=200, raw={})


def _run_body(**overrides):
    body = {
        "run_id": RUN_ID,
        "session_id": SESSION_ID,
        "objective": "work",
        "status": "running",
        "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": None,
        "duration_seconds": None,
        "summary": None,
        "metadata": {},
        "request_id": "req-1",
    }
    body.update(overrides)
    return body


def _session() -> Session:
    return Session.from_response(
        {
            "session_id": SESSION_ID, "agent_name": "codex", "status": "active",
            "started_at": "2026-01-01T00:00:00+00:00", "metadata": {},
        },
        meta=_meta(),
    )


def _recorder(response_body=None):
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=response_body or _run_body())

    return calls, handler


def _client(handler):
    return VoscusClient(
        api_key="agent-key", base_url="https://voscus.test",
        default_project_key="proj", transport=httpx.MockTransport(handler),
    )


# --- the SDK owns its version key -------------------------------------------


def test_start_sends_the_real_sdk_version():
    calls, handler = _recorder()
    with _client(handler) as client:
        client.runs.start(session=_session(), objective="work")

    metadata = json.loads(calls[0].content)["metadata"]
    assert metadata[_SDK_VERSION_KEY] == __version__


def test_a_caller_supplied_sdk_version_is_overwritten_not_transmitted():
    """The whole of "the SDK owns this key".

    The server cannot distinguish an SDK-set value from a hand-typed one, so the
    guarantee that can actually be made is about this client's own requests. A
    caller bypassing the SDK can still write anything, which is exactly why the
    value is documented as attested rather than verified.
    """
    calls, handler = _recorder()
    with _client(handler) as client:
        client.runs.start(
            session=_session(), objective="work",
            metadata={_SDK_VERSION_KEY: "99.99.99-forged"},
        )

    metadata = json.loads(calls[0].content)["metadata"]
    assert metadata[_SDK_VERSION_KEY] == __version__
    assert "99.99.99-forged" not in calls[0].content.decode()


def test_unrelated_caller_metadata_survives_the_merge():
    calls, handler = _recorder()
    supplied = {
        "repo": "voscus", "nested": {"a": [1, 2]},
        "voscus.environment": "ci", "voscus.framework": "openai_agents",
    }
    with _client(handler) as client:
        client.runs.start(session=_session(), objective="work", metadata=supplied)

    metadata = json.loads(calls[0].content)["metadata"]
    assert metadata["repo"] == "voscus"
    assert metadata["nested"] == {"a": [1, 2]}
    assert metadata["voscus.environment"] == "ci"
    assert metadata["voscus.framework"] == "openai_agents"
    assert metadata[_SDK_VERSION_KEY] == __version__


def test_the_sdk_populates_neither_framework_nor_environment():
    """It has no honest way to know either.

    There is no framework adapter in this repository to report one, and the
    environment is a logical label only the caller can state. Guessing from the
    host — env vars, paths, cloud metadata — is exactly what the contract
    forbids, so absence is the correct output.
    """
    calls, handler = _recorder()
    with _client(handler) as client:
        client.runs.start(session=_session(), objective="work")

    metadata = json.loads(calls[0].content)["metadata"]
    assert set(metadata) == {_SDK_VERSION_KEY}, (
        "the SDK must add its version and nothing else"
    )


def test_the_caller_object_is_not_mutated_by_the_merge():
    """A caller's dict is theirs; the SDK must copy before adding."""
    calls, handler = _recorder()
    supplied = {"repo": "voscus"}
    with _client(handler) as client:
        client.runs.start(session=_session(), objective="work", metadata=supplied)

    assert supplied == {"repo": "voscus"}, "the caller's mapping must be untouched"
    assert _SDK_VERSION_KEY in json.loads(calls[0].content)["metadata"]


def test_the_reserved_key_name_matches_the_server_contract():
    """The SDK spells the key locally because it must not import server modules.

    That independence is only safe while the two agree, so the agreement is
    asserted rather than assumed.
    """
    from voscus.domain_model.provenance import SDK_VERSION_KEY as server_key

    assert _SDK_VERSION_KEY == server_key


def test_the_version_is_importable_without_the_package_root():
    """The import-cycle regression.

    ``voscus_sdk/__init__`` imports ``client``, which imports this resource,
    before it assigns ``__version__``. Reading the version from the package root
    would therefore run against a half-initialised module. A leaf module has no
    such ordering.
    """
    import importlib

    module = importlib.import_module("voscus_sdk.version")
    assert module.__version__ == __version__
    source = (
        importlib.import_module("voscus_sdk.resources.runs").__file__
    )
    with open(source, encoding="utf-8") as handle:
        text = handle.read()
    assert "from voscus_sdk.version import __version__" in text
    assert "from voscus_sdk import __version__" not in text, (
        "importing the version from the package root reintroduces the cycle"
    )


# --- reading ----------------------------------------------------------------


def test_a_pending_run_with_no_start_time_parses():
    """Reserved PENDING Runs must stay readable through the SDK.

    The model previously required ``started_at``, so such a record raised on
    parse and was unreachable from any SDK caller.
    """
    run = Run.from_response(
        _run_body(status="pending", started_at=None), meta=_meta(),
    )
    assert run.status is RunStatus.PENDING
    assert run.started_at is None
    assert run.duration_seconds is None


def test_duration_is_derived_client_side_from_the_timestamps():
    started = datetime(2026, 1, 1, tzinfo=UTC)
    run = Run.from_response(
        _run_body(
            status="succeeded", started_at=started.isoformat(),
            completed_at=(started + timedelta(seconds=90)).isoformat(),
        ),
        meta=_meta(),
    )
    assert run.duration_seconds == 90.0


def test_duration_spans_whole_days():
    """`timedelta.seconds` would report 5430 for this; `total_seconds()` is the
    contract on both sides of the wire."""
    started = datetime(2026, 1, 1, tzinfo=UTC)
    run = Run.from_response(
        _run_body(
            status="succeeded", started_at=started.isoformat(),
            completed_at=(started + timedelta(hours=25, seconds=30)).isoformat(),
        ),
        meta=_meta(),
    )
    assert run.duration_seconds == 90030.0


def test_duration_is_null_while_a_run_is_still_going():
    run = Run.from_response(_run_body(status="running", completed_at=None), meta=_meta())
    assert run.duration_seconds is None


def test_the_sdk_field_name_matches_the_api_field_name():
    """One value, one name. A `duration` property beside a `duration_seconds`
    response field would invite exactly the drift this avoids."""
    assert hasattr(Run, "duration_seconds")
    assert "duration_seconds" in _run_body()


def test_complete_still_refuses_a_non_terminal_status():
    calls, handler = _recorder()
    with _client(handler) as client:
        run = Run.from_response(_run_body(), meta=_meta())
        with pytest.raises(Exception, match="terminal"):
            client.runs.complete(run, status=RunStatus.RUNNING)
    assert calls == [], "a client-side refusal must not reach the wire"


def test_the_merge_helper_is_pure():
    """Exercised directly so its contract is pinned independent of transport."""
    merged = RunsResource._with_sdk_version({"a": 1})
    assert merged == {"a": 1, _SDK_VERSION_KEY: __version__}
    assert RunsResource._with_sdk_version(None) == {_SDK_VERSION_KEY: __version__}


# --- explicit failure evidence, parsed tolerantly -----------------------------
#
# The server sends `failure_code`/`failure_summary` on every Run response. An
# SDK that *required* them would refuse to talk to any server predating the
# field, so absence must parse as None while a present non-null value is still
# shape-checked. `_run_body` above deliberately omits both, so it doubles as the
# older-server fixture.


def test_failure_evidence_is_parsed_when_the_server_sends_it():
    run = Run.from_response(
        _run_body(
            status="failed", completed_at="2026-01-01T00:01:00+00:00",
            summary="connector exploded", failure_code="reported_failed",
            failure_summary="connector exploded",
        ),
        meta=_meta(),
    )
    assert run.failure_code == "reported_failed"
    assert run.failure_summary == "connector exploded"


def test_a_response_omitting_the_failure_fields_still_parses():
    """Older-server compatibility: absent means "not reported by this server",
    never a parse error. `_run_body` sends neither key at all."""
    run = Run.from_response(_run_body(), meta=_meta())
    assert run.failure_code is None
    assert run.failure_summary is None


@pytest.mark.parametrize("status", ["cancelled", "succeeded", "timed_out"])
def test_explicit_nulls_parse_as_absent(status):
    run = Run.from_response(
        _run_body(
            status=status, completed_at="2026-01-01T00:01:00+00:00",
            summary="a reason", failure_code=None, failure_summary=None,
        ),
        meta=_meta(),
    )
    assert run.failure_code is None and run.failure_summary is None
    # The reason a CANCELLED Run carries lives here, not in failure_summary.
    assert run.summary == "a reason"


@pytest.mark.parametrize("name", ["failure_code", "failure_summary"])
@pytest.mark.parametrize("value", [7, [], {}, True])
def test_a_non_string_failure_field_is_refused(name, value):
    """Tolerant about absence is not the same as tolerant about garbage."""
    with pytest.raises(VoscusValidationError):
        Run.from_response(_run_body(**{name: value}), meta=_meta())
