"""Structural contracts for scoped repository and application-service seams."""

from __future__ import annotations

import inspect

import pytest

from voscus.db.action_relationships import (
    ActionRelationshipRepository,
    ActionRelationshipService,
    ActionRelationshipServiceInterface,
    SqliteActionRelationshipRepository,
)
from voscus.db.lifecycle_repository import (
    ActionReadRepository,
    AgentReadRepository,
    RunReadRepository,
    SessionReadRepository,
    SqliteAgentReadRepository,
)
from voscus.db.lifecycle_service import (
    ActionReadServiceInterface,
    LifecycleServiceInterface,
    RunServiceInterface,
    SessionRunLifecycleService,
    SessionServiceInterface,
)
from voscus.db.listing import SessionQuery
from voscus.db.project_service import (
    OperatorProjectReadRepository,
    ProjectOperatorReads,
    ProjectOperatorServiceInterface,
    ProjectService,
    ProjectServiceInterface,
    SqliteOperatorProjectRepository,
)
from voscus.db.scopes import AgentProjectScope, OperatorContext, ProjectScope
from voscus.db.store import connect_db, initialize_db


@pytest.fixture(name="db")
def _db():
    conn = connect_db(":memory:")
    initialize_db(conn)
    try:
        yield conn
    finally:
        conn.close()


def _public_methods(interface):
    return {
        name: member for name, member in inspect.getmembers(interface, inspect.isfunction)
        if not name.startswith("_")
    }


@pytest.mark.parametrize(
    "interface",
    [SessionReadRepository, RunReadRepository, ActionReadRepository,
     ActionRelationshipRepository],
)
def test_agent_and_relationship_repository_methods_require_a_typed_scope(interface):
    for name, method in _public_methods(interface).items():
        parameters = inspect.signature(method).parameters
        assert "scope" in parameters, f"{interface.__name__}.{name} is unscoped"


def test_operator_repository_methods_never_accept_bare_ownership_identifiers():
    for name, method in _public_methods(OperatorProjectReadRepository).items():
        parameters = inspect.signature(method).parameters
        assert {"scope", "operator"} & set(parameters), f"{name} is unscoped"
        assert "project_id" not in parameters
        assert "agent_id" not in parameters


@pytest.mark.parametrize("method_name", ["project_keys_for", "project_counts_for"])
def test_batched_project_reads_require_typed_operator_scope(method_name):
    method = _public_methods(OperatorProjectReadRepository)[method_name]
    parameters = inspect.signature(method).parameters

    assert parameters["operator"].annotation == "OperatorContext"
    assert "project_ids" in parameters


def test_concrete_repositories_satisfy_their_interfaces(db):
    agent = SqliteAgentReadRepository(db)
    relationships = SqliteActionRelationshipRepository(db)
    operator = SqliteOperatorProjectRepository(db)

    assert isinstance(agent, AgentReadRepository)
    assert isinstance(agent, SessionReadRepository)
    assert isinstance(agent, RunReadRepository)
    assert isinstance(agent, ActionReadRepository)
    assert isinstance(relationships, ActionRelationshipRepository)
    assert isinstance(operator, OperatorProjectReadRepository)


def test_concrete_services_satisfy_their_interfaces(db):
    lifecycle = SessionRunLifecycleService(db)
    relationships = ActionRelationshipService(db)
    projects = ProjectService(db)
    operator = ProjectOperatorReads(
        db, operator=OperatorContext(operator_id="operator-1"),
    )

    assert isinstance(lifecycle, LifecycleServiceInterface)
    assert isinstance(lifecycle, SessionServiceInterface)
    assert isinstance(lifecycle, RunServiceInterface)
    assert isinstance(lifecycle, ActionReadServiceInterface)
    assert isinstance(relationships, ActionRelationshipServiceInterface)
    assert isinstance(projects, ProjectServiceInterface)
    assert isinstance(operator, ProjectOperatorServiceInterface)


def test_scope_value_objects_reject_ambient_or_empty_identity():
    with pytest.raises(ValueError, match="project_id"):
        ProjectScope(project_id=" ")
    with pytest.raises(ValueError, match="agent_id"):
        AgentProjectScope(project_id="project-1", agent_id="")
    with pytest.raises(ValueError, match="operator_id"):
        OperatorContext(operator_id="")


def test_operator_service_builds_repository_scope_from_its_authenticated_context(db):
    seen = {}

    class FakeRepository:
        """Capture the typed operator scope supplied by the service."""

        def project_keys(self, *, scope):
            seen["scope"] = scope
            return ["key"]

    service = ProjectOperatorReads(
        db,
        operator=OperatorContext(operator_id="operator-7"),
        repository=FakeRepository(),
    )

    assert service.project_keys(project_id="project-9") == ["key"]
    assert seen["scope"].project_id == "project-9"
    assert seen["scope"].operator_id == "operator-7"


def test_lifecycle_service_builds_agent_scope_before_repository_access(db):
    seen = {}

    class FakeReads:
        """Capture one agent repository call and reject unrelated calls."""

        def get_session(self, *, scope, session_id):
            raise AssertionError("not called")

        def get_run(self, *, scope, run_id):
            raise AssertionError("not called")

        def list_sessions(  # pylint: disable=unused-argument
            self, *, scope, query, cursor=None,
        ):
            seen["scope"] = scope
            return [], None

        def list_runs(self, *, scope, query, cursor=None):
            raise AssertionError("not called")

        def list_actions(self, *, scope, query, cursor=None):
            raise AssertionError("not called")

    service = SessionRunLifecycleService(db, reads=FakeReads())
    assert service.list_sessions_for_agent(
        project_id="project-2", agent_id="agent-3", query=SessionQuery(),
    ) == ([], None)
    assert seen["scope"] == AgentProjectScope(
        project_id="project-2", agent_id="agent-3",
    )
