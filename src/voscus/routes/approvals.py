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

import logging
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from voscus.approvals.detail import compose_approval_detail
from voscus.approvals.expiration import effective_status, expiration_fields
from voscus.db.errors import (
    ApprovalAlreadyResolvedError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalValidationError,
)
from voscus.db.cursor import (
    Cursor,
    CursorSigningUnavailableError,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
    fingerprint,
    resolve_signing_key,
)
from voscus.db.listing import normalize_instant
from voscus.db.store import DatabaseError
from voscus.domain_model.common import DomainModelError, format_utc, parse_timestamp
from voscus.routes.support import (
    authorize_admin,
    check_agent_api_key,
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


# This endpoint is deployment-scoped: an authenticated operator may read every
# approval in the deployment, so there is no per-caller narrowing for a cursor to
# bind to. The scope fingerprint is therefore a constant naming the surface --
# honest about the fact that the scope IS the deployment, and deliberately not
# the operator's identity, which would make a cursor caller-bound and turn it
# into something authorization-adjacent. Ownership is enforced by the operator
# credential on every request, never by the cursor.
_APPROVALS_QUERY_KIND = "approvals_for_operator"
_APPROVALS_SCOPE = fingerprint({"surface": _APPROVALS_QUERY_KIND})


def _signing_key(request_id: str):
    """Resolve the cursor signing key, or a 503. Returns (key, error)."""
    try:
        return resolve_signing_key(
            current_app.config.get("VOSCUS_CURSOR_SIGNING_KEY")
        ), None
    except CursorSigningUnavailableError:
        # 503, not 400: the request was fine and the deployment is not. Failing
        # closed rather than falling back to an unsigned token, because an
        # optional signature is a downgrade hole -- and this cursor carries the
        # `as_of` that decides whether an approval reads as pending or expired.
        _log.error("voscus.approvals.cursor_key_missing", extra={"request_id": request_id})
        return None, request_id_error(
            503, "cursor_signing_unavailable",
            "Cursor pagination is not configured", request_id,
        )


def _filter_fingerprint(**filters) -> str:
    """Digest of the normalized filters, excluding page size and the cursor.

    `limit` is excluded because page size changes how much of an ordered
    sequence is returned, never which records are in it; binding it would forbid
    a client changing page size mid-traversal for no safety gain.
    """
    return fingerprint(filters)


def _list_item(row: dict[str, Any], *, now) -> dict[str, Any]:
    """Compose one list item (canonical envelope columns + expiration block)."""
    expires = parse_timestamp(row.get("expires_at"), name="expires_at", allow_none=True)
    created = parse_timestamp(row.get("created_at"), name="created_at", allow_none=True)
    return {
        "approval_id": row["escalation_id"],
        "decision_id": row["decision_id"],
        "action_id": row["action_id"],
        "project_id": row["project_id"],
        # Projected, not the stored column: the filter predicate uses the same
        # projection, so a row selected as `expired` can never render `pending`.
        "status": effective_status(row["status"], expires, now=now),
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
    # status defaults to 'pending' (absent param); an explicit value overrides.
    # The DEFAULTED value is what the fingerprint sees, so `?status=pending` and
    # an absent `status` mint interchangeable cursors -- otherwise a first page
    # and its own continuation would reject each other over a filter neither
    # caller changed.
    status = args.get("status", "pending")
    filters = {
        "status": status,
        "agent": args.get("agent") or args.get("actor"),
        "action_type": args.get("action_type"),
        "decision": args.get("decision"),
        "repository": args.get("repository"),
        "created_after": args.get("created_after"),
        "created_before": args.get("created_before"),
    }
    filter_fingerprint = _filter_fingerprint(**filters)

    key, key_error = _signing_key(request_id)
    if key_error is not None:
        return key_error

    cursor: tuple[str, str] | None = None
    as_of: datetime | None = None
    cursor_raw = args.get("cursor")
    if cursor_raw is not None:
        try:
            decoded = decode_cursor(
                cursor_raw, key=key, query_kind=_APPROVALS_QUERY_KIND,
                scope_fingerprint=_APPROVALS_SCOPE,
                filter_fingerprint=filter_fingerprint,
            )
        except InvalidCursorError:
            # One message for malformed, unsigned, wrong-version, wrong-filter
            # and the pre-Chunk-C bare token alike: every one of them means
            # "restart the traversal", and distinguishing them would describe the
            # server's key state and other callers' queries to no useful end.
            return request_id_error(400, "invalid_request", "cursor is invalid", request_id)
        cursor = (decoded.sort_value, decoded.tiebreak_id)
        as_of = parse_timestamp(decoded.as_of, name="as_of", allow_none=True)

    # ONE instant governs the whole response. Pinned into the cursor on the first
    # page and reused on every later one, so a traversal sees a single
    # pending/expired boundary -- otherwise an approval expiring mid-scan could
    # be skipped by one page and duplicated by the next. It is deliberately NOT
    # part of the filter fingerprint: it is carried BY the cursor, so folding it
    # into the fingerprint that validates the cursor would make every token
    # single-use.
    if as_of is None:
        as_of = datetime.now(timezone.utc)

    try:
        rows, next_cursor = svc.list_approvals(
            **filters, limit=limit, cursor=cursor, as_of=as_of,
        )
    except ApprovalValidationError as exc:
        return request_id_error(400, "invalid_request", str(exc), request_id)
    except (DatabaseError, sqlite3.Error):
        _log.error("voscus.approvals.list_failed", extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)

    encoded_next = None
    if next_cursor:
        encoded_next = encode_cursor(
            Cursor(
                query_kind=_APPROVALS_QUERY_KIND,
                scope_fingerprint=_APPROVALS_SCOPE,
                filter_fingerprint=filter_fingerprint,
                sort_value=next_cursor[0],
                tiebreak_id=next_cursor[1],
                as_of=normalize_instant(as_of),
            ),
            key=key,
        )

    body: dict[str, Any] = {
        # The same pinned instant the predicate used, so no field of one response
        # can disagree with another about whether an approval has expired.
        "approvals": [_list_item(row, now=as_of) for row in rows],
        "next_cursor": encoded_next,
        "request_id": request_id,
    }
    return jsonify(body), 200


def _presents_agent_credential() -> bool:
    return bool(request.headers.get("Authorization") or request.headers.get("X-Voscus-API-Key"))


def _get_approval_for_agent(approval_id: str, request_id: str):
    """Agent read of ONE approval: only its own, only the canonical envelope.

    Lets an agent wait on the approval its ESCALATE created (`approval_id` from
    POST /decisions) without operator credentials. Least privilege:
    - ownership is the approval's Action's agent (`actions.agent_id`), the same
      link the executions routes use;
    - non-disclosing: another agent's approval and an unknown id both answer
      404 approval_not_found, so an agent cannot probe for other approvals;
    - the response is the canonical approval envelope (projected `status` plus
      the `expiration` block) -- never the operator detail view (review
      history, human summary, risk internals).
    Read-only: list, approve, reject and cancel stay operator-only.
    """
    # Deferred like _ok_approval's import of the same module.
    # pylint: disable-next=import-outside-toplevel
    from voscus.db.domain_store import load_approval, load_canonical_action

    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    now = datetime.now(timezone.utc)
    try:
        approval = load_approval(svc.connection, approval_id)
        action = (
            load_canonical_action(svc.connection, approval.action_id)
            if approval is not None else None
        )
    except (DatabaseError, DomainModelError, sqlite3.Error):
        _log.error("voscus.approvals.get_failed", extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    if approval is None or action is None or action.actor.actor_id != auth.principal.id:
        return request_id_error(404, "approval_not_found", "Approval not found", request_id)
    body = approval.to_dict()
    body["status"] = effective_status(approval.status.value, approval.expires_at, now=now)
    body["expiration"] = expiration_fields(
        status=approval.status.value, created_at=approval.requested_at,
        expires_at=approval.expires_at, now=now,
    )
    body["request_id"] = request_id
    return jsonify(body), 200


@approvals_blueprint.get("/approvals/<approval_id>")
def get_approval_route(approval_id: str):  # pylint: disable=too-many-return-statements
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    # An operator key always takes the operator path (unchanged). Only a request
    # carrying NO admin key but an agent credential takes the agent path.
    if not request.headers.get("X-Voscus-Admin-Key") and _presents_agent_credential():
        return _get_approval_for_agent(approval_id, request_id)
    _principal, auth_error = _authorize()
    if auth_error is not None:
        return inject_request_id(auth_error, request_id)
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err

    # No expiry sweep: a GET writes nothing. `compose_approval_detail` already
    # projects expiry through `is_expired`, and one instant is resolved here and
    # threaded in, so every field of one response agrees with itself.
    now = datetime.now(timezone.utc)
    try:
        detail = compose_approval_detail(svc.connection, approval_id, now=now)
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
