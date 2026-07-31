"""Operator-facing approval projections (Flask-independent, reusable).

Deterministic, presentation-agnostic helpers that turn already-persisted governance
state into operator-facing views — an expiration projection, a human-readable summary
(`ApprovalSummaryFormatter`), and a full detail composer (`compose_approval_detail`).
Import submodules directly (e.g. ``from voscus.approvals.detail import
compose_approval_detail``); this package intentionally keeps ``__init__`` free of heavy
imports so low-level callers (the DB service) can import ``expiration`` without a cycle.
"""
