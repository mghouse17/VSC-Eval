"""Resource classes: one per API concept, constructed with transport + config."""

from __future__ import annotations

from voscus_sdk.resources.approvals import Approvals
from voscus_sdk.resources.base import Resource
from voscus_sdk.resources.decisions import Decisions
from voscus_sdk.resources.executions import Executions
from voscus_sdk.resources.runs import RunsResource
from voscus_sdk.resources.sessions import SessionsResource

__all__ = [
    "Resource",
    "Decisions",
    "Approvals",
    "Executions",
    "SessionsResource",
    "RunsResource",
]
