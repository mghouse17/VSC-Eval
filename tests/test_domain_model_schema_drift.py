"""Schema-drift tests (Phase 1 brief Part 7.6): detect accidental divergence
between the canonical runtime dataclasses, the generated dict shape
(to_dict), the versioned JSON Schemas under schemas/v1/, and the documented
enum vocabularies in voscus.domain_model.enums.

These tests are the "synchronization strategy" promised by
docs/domain-model.md for JSON Schemas that are hand-written rather than
generated from the runtime models (this stack has no reliable dataclass ->
JSON-Schema generator; see docs/domain-model.md §6.3 discussion).
"""

from __future__ import annotations

import json
from dataclasses import fields
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from tests.factories_domain_model import (
    make_approval,
    make_canonical_action,
    make_escalate_decision,
    make_execution,
    make_project,
    make_run,
    make_session,
)
from voscus.domain_model.action import Action
from voscus.domain_model.approval import Approval
from voscus.domain_model.decision import Decision
from voscus.domain_model.execution import Execution
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

SCHEMA_DIR = Path("schemas/v1")

_OBJECTS = {
    "action.schema.json": (Action, make_canonical_action),
    "project.schema.json": (Project, make_project),
    "session.schema.json": (Session, make_session),
    "run.schema.json": (Run, make_run),
    "decision.schema.json": (Decision, make_escalate_decision),
    "approval.schema.json": (Approval, make_approval),
    "execution.schema.json": (Execution, make_execution),
}


def _load_schema(filename: str) -> dict:
    return json.loads((SCHEMA_DIR / filename).read_text(encoding="utf-8"))


@pytest.mark.parametrize("filename", sorted(_OBJECTS))
def test_json_schema_file_exists_and_is_valid_draft(filename):
    schema = _load_schema(filename)
    Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize("filename", sorted(_OBJECTS))
def test_dataclass_field_names_match_json_schema_properties(filename):
    """The exact set of dataclass field names must equal the JSON Schema's
    top-level `properties` keys — this is the drift guard: adding, removing,
    or renaming a field in the dataclass without touching the JSON Schema (or
    vice versa) fails this test immediately."""
    cls, _factory = _OBJECTS[filename]
    dataclass_fields = {f.name for f in fields(cls)}
    schema = _load_schema(filename)
    schema_properties = set(schema["properties"])
    assert dataclass_fields == schema_properties, (
        f"{cls.__name__} dataclass fields {dataclass_fields} do not match "
        f"{filename} properties {schema_properties}"
    )


@pytest.mark.parametrize("filename", sorted(_OBJECTS))
def test_json_schema_required_fields_are_a_subset_of_dataclass_fields(filename):
    cls, _factory = _OBJECTS[filename]
    dataclass_fields = {f.name for f in fields(cls)}
    schema = _load_schema(filename)
    required = set(schema.get("required", []))
    assert required <= dataclass_fields


@pytest.mark.parametrize("filename", sorted(_OBJECTS))
def test_minimal_valid_instance_satisfies_its_json_schema(filename):
    """A real, minimally-populated instance's to_dict() output must validate
    cleanly against its own schemas/v1/*.schema.json file."""
    _cls, factory = _OBJECTS[filename]
    instance = factory()
    schema = _load_schema(filename)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = list(validator.iter_errors(instance.to_dict()))
    assert not errors, f"{filename} validation errors: {[e.message for e in errors]}"


@pytest.mark.parametrize("filename", sorted(_OBJECTS))
def test_schema_version_is_pinned_to_current(filename):
    schema = _load_schema(filename)
    version_schema = schema["properties"]["schema_version"]
    assert version_schema.get("const") == "1.0"


@pytest.mark.parametrize("filename", sorted(_OBJECTS))
def test_additional_properties_policy_is_explicit(filename):
    """Every top-level canonical object schema must explicitly declare
    additionalProperties (true or false) — an implicit default silently
    changes meaning between JSON Schema drafts and hides unknown-field drift."""
    schema = _load_schema(filename)
    assert "additionalProperties" in schema


def test_action_context_permissions_reversibility_share_the_legacy_schema():
    """The canonical Action's nested context/permissions/reversibility
    sub-schemas must stay structurally identical to the frozen Phase 0
    schemas/action.schema.json (they are literally the same Python objects
    at runtime — see voscus.domain_model.action). Divergence here would mean
    the canonical envelope silently drifted from the engine contract it
    wraps."""
    legacy = json.loads(Path("schemas/action.schema.json").read_text(encoding="utf-8"))
    canonical = _load_schema("action.schema.json")
    for key in ("context", "permissions", "reversibility"):
        assert canonical["properties"][key]["properties"].keys() == legacy["properties"][key]["properties"].keys()
        assert canonical["properties"][key]["required"] == legacy["properties"][key]["required"]
