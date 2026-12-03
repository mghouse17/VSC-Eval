"""The legacy-Project inventory: what this deployment has, and what is known.

Explicit provisioning arrived with migrations 031/032. A deployment upgraded
from Phase 1 therefore carries Projects nobody deliberately created, and
``check_project_key_collisions.py`` only ever reported the subset that *blocks*
migration 031 -- keys mapping to more than one Project. ``--inventory`` answers
the other question: every Project, its keys, its grants, and where each came
from.

The provenance classification is the part worth being careful about. A key with
no ``create_idempotency_key`` is tempting to label "backfilled by 031", and that
would be wrong: a raw alias inserted long after 031 legally carries NULL too,
and this very test file creates one. The database cannot distinguish them, so
the report says so rather than guessing. These tests exist mostly to keep it
honest about that.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.subprocess_support import run_isolated
from voscus.db import domain_store
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.migration_runner import apply_migrations
from voscus.db.project_service import ProjectService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType
from voscus.domain_model.project import Project
from voscus.domain_model.session import Session

sys.path.insert(0, str(Path("scripts").resolve()))
from check_project_key_collisions import (  # noqa: E402  pylint: disable=wrong-import-position
    inventory_projects,
    main,
)

_SCRIPT = Path("scripts/check_project_key_collisions.py")
_MIGRATIONS = Path("src/voscus/db/migrations")
OPERATOR = "operator-alice"


def _seed(tmp_path):
    """One Project of each provenance shape the report must distinguish."""
    conn = connect_db(str(tmp_path / "inventory.db"))
    initialize_db(conn)
    service = ProjectService(conn)

    explicit, _ = service.create_project(
        project_key="explicit", name="Explicit", owner=OPERATOR,
        description="documented", metadata={"team": "core"},
        grant_agent_ids=("agent-1", "agent-2"), operation_key="e1",
    )
    ungranted, _ = service.create_project(
        project_key="ungranted", name="Ungranted", owner=OPERATOR, operation_key="u1",
    )
    # A raw alias: legal, and indistinguishable from a 031 backfill.
    with conn:
        conn.execute(
            """INSERT INTO project_keys (project_key, project_id, created_by, created_at)
               VALUES (?, ?, ?, ?)""",
            ("alias", explicit.project_id, "legacy", "2020-01-01T00:00:00+00:00"),
        )
    conn.commit()
    return conn, explicit, ungranted


def _by_id(projects, project_id):
    return next(p for p in projects if p["project_id"] == project_id)


def test_every_project_is_listed_not_only_colliding_ones(tmp_path):
    conn, explicit, ungranted = _seed(tmp_path)
    try:
        projects = inventory_projects(conn)
        assert {p["project_id"] for p in projects} == {
            explicit.project_id, ungranted.project_id,
        }
    finally:
        conn.close()


def test_provenance_is_classified_only_as_far_as_the_evidence_supports(tmp_path):
    """The claim the report must not overstate.

    A NULL creation key means the database has no record of who created the
    binding -- not that migration 031 created it. Labelling it "031-backfilled"
    would put a guess in an operator's hands as though it were a finding.
    """
    conn, explicit, _ungranted = _seed(tmp_path)
    try:
        keys = {k["project_key"]: k["provenance"] for k in
                _by_id(inventory_projects(conn), explicit.project_id)["keys"]}
        assert keys["explicit"] == "explicitly_provisioned"
        assert keys["alias"] == "no_creation_provenance"
        assert "backfill" not in json.dumps(keys).lower()
    finally:
        conn.close()


def test_a_pre_031_database_reports_classification_as_unavailable(tmp_path):
    """Before 031 there is no project_keys table at all.

    Inferring keys from the grant table would silently invent the very mapping
    031 refuses to guess at, so the report declines instead.
    """
    before = tmp_path / "before"
    before.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        if path.stem < "031_project_keys_and_grants":
            (before / path.name).write_bytes(path.read_bytes())

    conn = connect_db(str(tmp_path / "pre031.db"))
    try:
        apply_migrations(conn, before)
        project = Project(name="pre-031", created_by="agent-1")
        with conn:
            domain_store.insert_project(conn, project)
            conn.execute(
                "INSERT INTO api_project_scopes (agent_id, project_scope, project_id) "
                "VALUES (?, ?, ?)",
                ("agent-1", "historical", project.project_id),
            )
        conn.commit()

        entry = _by_id(inventory_projects(conn), project.project_id)
        assert entry["keys_classified"] is False
        assert entry["keys"] == []
        # Grants exist in both schema versions and are still reported: they say
        # which agents could reach the Project even when the key mapping cannot.
        assert entry["granted_agents"] == ["agent-1"]
    finally:
        conn.close()


def test_grants_multiple_keys_and_absent_metadata_are_all_reported(tmp_path):
    conn, explicit, ungranted = _seed(tmp_path)
    try:
        projects = inventory_projects(conn)
        first = _by_id(projects, explicit.project_id)
        assert first["granted_agents"] == ["agent-1", "agent-2"]
        assert [k["project_key"] for k in first["keys"]] == ["alias", "explicit"]
        assert first["has_description"] is True
        assert first["has_metadata"] is True

        second = _by_id(projects, ungranted.project_id)
        assert second["granted_agents"] == [], "a Project with no grants is legal"
        assert second["has_description"] is False
        assert second["has_metadata"] is False
    finally:
        conn.close()


def test_metadata_values_never_appear_in_the_report(tmp_path):
    """Presence, not content.

    An inventory answers "which Projects predate a field requirement". Dumping
    arbitrary caller-supplied metadata into an operator report would disclose
    whatever anyone happened to put there.
    """
    conn, _explicit, _ungranted = _seed(tmp_path)
    try:
        rendered = json.dumps(inventory_projects(conn))
        assert "core" not in rendered, "metadata values must not be reported"
        assert "documented" not in rendered, "description text must not be reported"
    finally:
        conn.close()


def test_linked_record_counts_are_reported(tmp_path):
    conn, explicit, _ungranted = _seed(tmp_path)
    try:
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="explicit", agent_name="codex",
            metadata={}, operation_key="inv-session",
        )
        service.start_run(
            session.session_id, agent_id="agent-1", project_scope="explicit",
            objective="work", metadata={}, operation_key="inv-run",
        )
        conn.commit()

        counts = _by_id(inventory_projects(conn), explicit.project_id)["bound_records"]
        assert counts["sessions"] == 1
        assert counts["runs"] == 1
        assert counts["actions"] == 0
    finally:
        conn.close()


def test_ordering_is_deterministic(tmp_path):
    """Two runs against an unchanged database must produce identical output.

    Otherwise the report cannot be diffed, which is most of what an inventory is
    for. Ordering is ``(created_at, project_id)``, so the interesting case is
    Projects sharing a timestamp -- the tie has to break on something stable.

    The shared timestamp is set at INSERT time rather than patched in
    afterwards: ``created_at`` is immutable provenance and migration 039's
    trigger refuses to rewrite it, which is itself the right answer.
    """
    conn = connect_db(str(tmp_path / "ordering.db"))
    try:
        initialize_db(conn)
        same_moment = datetime(2026, 1, 1, tzinfo=UTC)
        ids = []
        for index in range(4):
            project = Project(
                name=f"same-moment-{index}", created_by=OPERATOR,
                created_at=same_moment, updated_at=same_moment,
            )
            with conn:
                domain_store.insert_project(conn, project)
            ids.append(project.project_id)
        conn.commit()

        first = [p["project_id"] for p in inventory_projects(conn)]
        second = [p["project_id"] for p in inventory_projects(conn)]
        assert first == second
        assert first == sorted(ids), "equal timestamps must break on project_id"
    finally:
        conn.close()


@pytest.mark.parametrize("as_json", [False, True])
def test_the_cli_renders_both_output_modes_and_always_exits_zero(tmp_path, capsys, as_json):
    """An inventory reports; it does not gate.

    Only the collision mode blocks a migration, and conflating the two would
    make a routine audit look like a failed preflight in CI.
    """
    conn, explicit, _ungranted = _seed(tmp_path)
    conn.close()
    argv = ["--db", str(tmp_path / "inventory.db"), "--inventory"]
    if as_json:
        argv.append("--json")

    assert main(argv) == 0
    out = capsys.readouterr().out
    if as_json:
        payload = json.loads(out)
        assert {p["project_id"] for p in payload["projects"]} >= {explicit.project_id}
    else:
        assert "2 Project(s)." in out
        assert "explicitly_provisioned" in out
        assert "no_creation_provenance" in out


def test_the_collision_mode_is_unchanged(tmp_path):
    """--inventory is additive; the migration gate keeps its own behaviour."""
    conn, _explicit, _ungranted = _seed(tmp_path)
    conn.close()
    assert main(["--db", str(tmp_path / "inventory.db")]) == 0


def test_the_script_runs_as_a_subprocess(tmp_path):
    """The shipped entry point, exercised the way an operator would.

    Through ``run_isolated`` rather than ``subprocess.run``: under pytest's
    capture the inherited standard handles are not real OS handles, so a plain
    call fails on Windows with ``OSError: [WinError 6]`` while duplicating
    whichever one it left alone. That is a defect in the call, not flakiness in
    the environment -- see ``tests/subprocess_support`` -- and the helper exists
    so it cannot be reintroduced at a new call site.
    """
    conn, _explicit, _ungranted = _seed(tmp_path)
    conn.close()
    result = run_isolated([
        sys.executable, str(_SCRIPT), "--db", str(tmp_path / "inventory.db"),
        "--inventory", "--json",
    ])
    payload = json.loads(result.stdout)
    assert len(payload["projects"]) == 2


def test_the_inventory_opens_the_database_read_only(tmp_path):
    """A reporting tool must not be able to change what it reports on."""
    conn, _explicit, _ungranted = _seed(tmp_path)
    conn.close()
    before = Path(tmp_path / "inventory.db").read_bytes()
    assert main(["--db", str(tmp_path / "inventory.db"), "--inventory"]) == 0
    assert Path(tmp_path / "inventory.db").read_bytes() == before
