"""Deterministic operator-facing approval summary (no LLM).

`ApprovalSummaryFormatter` is a tiny, pure, presentation-agnostic formatter shared by
every operator interface (HTTP detail, CLI, and any future web/Slack surface) so the
human summary reads identically everywhere. It takes an already-composed
`ApprovalSummaryContext` (built by the detail composer from persisted records) and
renders the fixed block layout — it performs no I/O and makes no risk/policy decisions.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ApprovalSummaryContext", "ApprovalSummaryFormatter"]


@dataclass(frozen=True)
class ApprovalSummaryContext:
    """The safe, already-projected fields a human summary is rendered from."""

    title: str
    requested_by: str
    repository: str | None
    risk: str
    reason: str
    decision: str


class ApprovalSummaryFormatter:
    """Renders an `ApprovalSummaryContext` into the canonical operator summary block."""

    @staticmethod
    def render(ctx: ApprovalSummaryContext) -> str:
        lines: list[str] = [ctx.title, "", f"Requested by {ctx.requested_by}", ""]
        if ctx.repository:
            lines += ["Repository:", ctx.repository, ""]
        lines += [
            "Risk:", ctx.risk, "",
            "Reason:", ctx.reason, "",
            "Decision:", ctx.decision,
        ]
        return "\n".join(lines)
