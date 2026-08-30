"""Operator-facing Approval Lifecycle API — list, inspect, approve, reject, cancel.

Thin HTTP surface over the authoritative approval lifecycle already owned by
``DatabaseService`` (the ``resolve_escalation`` compare-and-swap + audit chain) and the
read-only detail composer (``voscus.approvals``). These routes NEVER evaluate policy,
recompute risk, or mutate actions — they project persisted governance state and resolve
the pending approval, and the existing ``ApprovalWaiter`` resumes any blocked execution.

Auth is operator/admin (``X-Voscus-Admin-Key``). Resolution is expiry-aware and
idempotent: a repeat resolution matching the existing outcome replays it (200); a
conflicting one is 409; an expired approval is 409; unknown is 404.
"""

from __future__ import annotations

import base64
import binascii
import logging
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from voscus.approvals.detail import compose_approval_detail
from voscus.approvals.expiration import expiration_fields
from voscus.db.errors import (
    ApprovalAlreadyResolvedError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalValidationError,
)
from voscus.db.store import DatabaseError
from voscus.domain_model.common import DomainModelError, format_utc, parse_timestamp
from voscus.routes.support import (
    authorize_admin,
    inject_request_id,
    load_json_object_request,
    request_id_error,
    require_admin_principal,
    resolve_header_request_id,
)

_log = logging.getLogger(__name__)

approvals_blueprint = Blueprint("approvals", __name__)

_MAX_LIMIT = 1000
_DEFAULT_LIMIT = 50
# The requested outcome each verb maps to, and the terminal status it produces.
_VERB_OUTCOME: dict[str, str] = {"approve": "approved", "reject": "rejected",
                                 "cancel": "cancelled"}
# `reviewer` is deliberately absent (audit Gate 1 item 2). A reviewer the caller
# can choose is not provenance: the route previously took the body's `reviewer`
# in preference to the authenticated principal and stamped the result
# "api_self_asserted", which authorization cannot trust. The reviewer is now the
# authenticated principal, always.
#
# `conditions` is accepted-then-rejected rather than silently dropped: Voscus has
# no condition evaluator, and an accepted-but-ignored approval condition is a
# silent security downgrade.
_RESOLVE_BODY_FIELDS = frozenset({"reason", "conditions"})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _authorize():
    """Admin-authenticate + authorize; returns (principal, None) or (None, error)."""
    auth = authorize_admin()
    if auth.error is not None:
        return None, auth.error
    assert auth.principal is not None
    authz = require_admin_principal(auth.principal)
    if authz.error is not None:
        return None, authz.error
    return auth.principal, None


def _service(request_id: str):
    svc = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is None:
        return None, request_id_error(
            503, "db_not_configured", "Approval service is not available", request_id
        )
    return svc, None


def _encode_cursor(created_at: str, escalation_id: str) -> str:
    raw = f"{created_at}|{escalation_id}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_cursor(token: str) -> tuple[str, str] | None:
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    created_at, sep, escalation_id = raw.partition("|")
    if not sep or not created_at or not escalation_id:
        return None
    return created_at, escalation_id


def _list_item(row: dict[str, Any], *, now) -> dict[str, Any]:
    """Compose one list item (canonical envelope columns + expiration block)."""
    expires = parse_timestamp(row.get("expires_at"), name="expires_at", allow_none=True)
    created = parse_timestamp(row.get("created_at"), name="created_at", allow_none=True)
    return {
        "approval_id": row["escalation_id"],
        "decision_id": row["decision_id"],
        "action_id": row["action_id"],
        "project_id": row["project_id"],
        "status": row["status"],
        "role": row["role"],
        "urgency": row["urgency"],
        "reviewer": row["reviewer"],
        "review_outcome": row["review_outcome"],
        "reason": row["reason"],
        # format_utc, not the raw column: escalations.created_at is written by
        # SQLite's DEFAULT CURRENT_TIMESTAMP, which stores 'YYYY-MM-DD HH:MM:SS'
        # -- space-separated and carrying NO offset. Emitting that verbatim gave
        # clients a naive timestamp they had to guess the zone for, on the same
        # response whose `expiration` block was already computed from the parsed
        # UTC instant. One canonical form now, from one helper.
        "requested_at": format_utc(row["created_at"], name="created_at"),
        "responded_at": format_utc(row["resolved_at"], name="resolved_at"),
        "expires_at": format_utc(row["expires_at"], name="expires_at"),
        "action_type": row["action_type"],
        "decision": row["decision"],
        "agent_id": row["agent_id"],
        "target_system": row["target_system"],
        "target_resource": row["target_resource"],
        "expiration": expiration_fields(
            status=row["status"], created_at=created, expires_at=expires, now=now,
        ),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@approvals_blueprint.get("/approvals")
def list_approvals_route():  # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    _principal, auth_error = _authorize()
    if auth_error is not None:
        return inject_request_id(auth_error, request_id)
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err

    args = request.args
    limit_raw = args.get("limit")
    limit = _DEFAULT_LIMIT
    if limit_raw is not None:
        try:
            limit = int(limit_raw)
        except ValueError:
            return request_id_error(400, "invalid_request", "limit must be an integer", request_id)
        if not 1 <= limit <= _MAX_LIMIT:
            return request_id_error(
                400, "invalid_request", f"limit must be between 1 and {_MAX_LIMIT}", request_id
            )
    cursor: tuple[str, str] | None = None
    cursor_raw = args.get("cursor")
    if cursor_raw is not None:
        cursor = _decode_cursor(cursor_raw)
        if cursor is None:
            return request_id_error(400, "invalid_request", "cursor is invalid", request_id)

    # status defaults to 'pending' (absent param); an explicit value overrides.
    status = args.get("status", "pending")
    now = datetime.now(timezone.utc)
    try:
        rows, next_cursor = svc.list_approvals(
            status=status,
            agent=args.get("agent") or args.get("actor"),
            action_type=args.get("action_type"),
            decision=args.get("decision"),
            repository=args.get("repository"),
            created_after=args.get("created_after"),
            created_before=args.get("created_before"),
            limit=limit,
            cursor=cursor,
        )
    except ApprovalValidationError as exc:
        return request_id_error(400, "invalid_request", str(exc), request_id)
    except (DatabaseError, sqlite3.Error):
        _log.error("voscus.approvals.list_failed", extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)

    body: dict[str, Any] = {
        "approvals": [_list_item(row, now=now) for row in rows],
        "next_cursor": _encode_cursor(*next_cursor) if next_cursor else None,
        "request_id": request_id,
    }
    return jsonify(body), 200


@approvals_blueprint.get("/approvals/<approval_id>")
def get_approval_route(approval_id: str):  # pylint: disable=too-many-return-statements
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    _principal, auth_error = _authorize()
    if auth_error is not None:
        return inject_request_id(auth_error, request_id)
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err

    try:
        svc.sweep_approval_expiry(approval_id)  # lazy expiry before read
        detail = compose_approval_detail(svc.connection, approval_id)
    except (DatabaseError, DomainModelError, sqlite3.Error):
        _log.error("voscus.approvals.get_failed", extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    if detail is None:
        return request_id_error(404, "approval_not_found", "Approval not found", request_id)
    detail["request_id"] = request_id
    return jsonify(detail), 200


def _resolve(approval_id: str, verb: str):  # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    principal, auth_error = _authorize()
    if auth_error is not None:
        return inject_request_id(auth_error, request_id)
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err

    req = load_json_object_request(required_fields=())
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data if req.data is not None else {}
    if set(data) - _RESOLVE_BODY_FIELDS:
        return request_id_error(400, "invalid_request", "Request contains unsupported fields",
                                request_id)
    reason = data.get("reason")
    if reason is not None and not isinstance(reason, str):
        return request_id_error(400, "invalid_request", "reason must be a string", request_id)
    if data.get("conditions") is not None:
        # Rejected, not ignored. Voscus cannot evaluate conditions, and an
        # approval condition that is accepted and then dropped is a silent
        # security downgrade — the operator believes they constrained the
        # approval when they did not.
        return request_id_error(
            400, "unsupported_field",
            "conditions are not supported and cannot be enforced", request_id,
        )

    outcome = _VERB_OUTCOME[verb]
    # The reviewer IS the authenticated principal. Unconditionally. Taking a
    # caller-supplied name here is what made provenance unverifiable, and
    # authorization now refuses anything that is not api_authenticated.
    reviewed_by = principal.id
    effective_reason = reason if (isinstance(reason, str) and reason.strip()) else (
        f"{outcome} via operator API"
    )

    identity_source = (
        "api_shared_credential"
        if principal.id.startswith("shared:") else "api_authenticated"
    )
    try:
        svc.resolve_approval(
            approval_id=approval_id, outcome=outcome, reason=effective_reason,
            reviewed_by=reviewed_by, identity_source=identity_source,
        )
    except ApprovalNotFoundError:
        return request_id_error(404, "approval_not_found", "Approval not found", request_id)
    except ApprovalExpiredError:
        return request_id_error(409, "approval_expired",
                                "The approval has expired.", request_id)
    except ApprovalAlreadyResolvedError as exc:
        if exc.status == outcome:  # idempotent replay of the same outcome
            return _ok_approval(svc, approval_id, request_id)
        return request_id_error(
            409, "approval_already_resolved",
            f"The approval is already {exc.status}.", request_id
        )
    except ApprovalValidationError as exc:
        return request_id_error(400, "invalid_request", str(exc), request_id)
    except (DatabaseError, sqlite3.Error):
        _log.error("voscus.approvals.resolve_failed",
                   extra={"request_id": request_id, "verb": verb})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)

    return _ok_approval(svc, approval_id, request_id)


def _ok_approval(svc, approval_id: str, request_id: str):
    """Return the canonical approval record (post-resolution) with the envelope id."""
    from voscus.db.domain_store import load_approval  # pylint: disable=import-outside-toplevel
    approval = load_approval(svc.connection, approval_id)
    if approval is None:  # resolved then vanished — should not happen
        return request_id_error(404, "approval_not_found", "Approval not found", request_id)
    body = approval.to_dict()
    body["request_id"] = request_id
    return jsonify(body), 200


@approvals_blueprint.post("/approvals/<approval_id>/approve")
def approve_route(approval_id: str):
    return _resolve(approval_id, "approve")


@approvals_blueprint.post("/approvals/<approval_id>/reject")
def reject_route(approval_id: str):
    return _resolve(approval_id, "reject")


@approvals_blueprint.post("/approvals/<approval_id>/cancel")
def cancel_route(approval_id: str):
    return _resolve(approval_id, "cancel")
