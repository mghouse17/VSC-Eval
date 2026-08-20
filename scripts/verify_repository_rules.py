#!/usr/bin/env python3
"""Verify exported GitHub repository rules against the Phase 1 contract.

Read-only by construction. This never writes a repository setting; it compares a
document GitHub produced against ``config/phase1_repository_rules.yaml``.

Two things make this more than a field comparison.

**The effective result across every applicable ruleset.** GitHub evaluates all
active rulesets whose target matches a ref, and the *weakest* applicable one
decides what a merge can get away with. Checking whether some single returned
object looks conforming would miss a permissive sibling entirely, so rules are
unioned across every matching ruleset and a permissive one cannot be masked by a
strict one.

**A 403 is not a pass.** On a private repository without GitHub Pro the rules API
returns 403 for both the modern ``/rulesets`` and legacy ``/branches/*/protection``
endpoints, even for an admin token. That is an *unavailable* gate carrying the
API's own message, never a satisfied one.

Exit codes: 0 conforming, 1 violations found, 2 the export could not be obtained.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess  # nosec B404 - fixed argv, never a shell
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import yaml

CONTRACT_PATH = Path(__file__).resolve().parents[1] / "config" / "phase1_repository_rules.yaml"
CODEOWNERS_PATH = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"

EXIT_OK = 0
EXIT_VIOLATIONS = 1
EXIT_UNAVAILABLE = 2

STATUS_VERIFIED = "verified"
STATUS_FAILED = "failed"
STATUS_UNAVAILABLE = "unavailable"


class RulesUnavailableError(RuntimeError):
    """The export could not be obtained, so nothing can be concluded."""


@dataclass
class EffectiveRules:  # pylint: disable=too-many-instance-attributes
    """Rules unioned across every active ruleset applicable to the target ref.

    Each boolean answers "does at least one active applicable ruleset impose
    this?", because that is what actually constrains a merge. ``bypass_actors``
    is the union too: a bypass granted anywhere is a bypass.
    """

    require_pull_request: bool = False
    require_branch_up_to_date: bool = False
    block_force_push: bool = False
    block_deletion: bool = False
    require_code_owner_review: bool = False
    required_approving_review_count: int = 0
    bypass_actors: list[Any] = field(default_factory=list)
    # check name -> integration id (None when the export does not say)
    required_checks: dict[str, int | None] = field(default_factory=dict)
    considered_rulesets: list[str] = field(default_factory=list)
    inactive_rulesets: list[str] = field(default_factory=list)


def load_contract(path: Path = CONTRACT_PATH) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _ruleset_applies(ruleset: Mapping[str, Any], target_ref: str) -> bool:
    """Whether a ruleset's ref conditions include the release branch.

    An empty include list means the ruleset does not name refs, so it is not
    treated as applying: silently assuming it covers everything would let an
    unrelated ruleset satisfy the contract.
    """
    conditions = (ruleset.get("conditions") or {}).get("ref_name") or {}
    include = [str(item) for item in _as_list(conditions.get("include"))]
    exclude = [str(item) for item in _as_list(conditions.get("exclude"))]
    if target_ref in exclude:
        return False
    return target_ref in include or "~ALL" in include or "~DEFAULT_BRANCH" in include


def from_rulesets(rulesets: Sequence[Mapping[str, Any]], target_ref: str) -> EffectiveRules:
    """Union the modern rulesets export."""
    effective = EffectiveRules()
    for ruleset in rulesets:
        name = str(ruleset.get("name", ruleset.get("id", "<unnamed>")))
        if not _ruleset_applies(ruleset, target_ref):
            continue
        if str(ruleset.get("enforcement", "")).lower() != "active":
            # `evaluate` reports violations without blocking a merge, which is
            # indistinguishable from no protection at the moment it matters.
            effective.inactive_rulesets.append(name)
            continue
        effective.considered_rulesets.append(name)
        effective.bypass_actors.extend(_as_list(ruleset.get("bypass_actors")))

        for rule in _as_list(ruleset.get("rules")):
            kind = str(rule.get("type", ""))
            parameters = rule.get("parameters") or {}
            if kind == "pull_request":
                effective.require_pull_request = True
                effective.require_code_owner_review |= bool(
                    parameters.get("require_code_owner_review")
                )
                effective.required_approving_review_count = max(
                    effective.required_approving_review_count,
                    int(parameters.get("required_approving_review_count") or 0),
                )
            elif kind == "non_fast_forward":
                effective.block_force_push = True
            elif kind == "deletion":
                effective.block_deletion = True
            elif kind == "required_status_checks":
                effective.require_branch_up_to_date |= bool(
                    parameters.get("strict_required_status_checks_policy")
                )
                for check in _as_list(parameters.get("required_status_checks")):
                    context = str(check.get("context", ""))
                    integration = check.get("integration_id")
                    effective.required_checks[context] = (
                        int(integration) if integration is not None else None
                    )
    return effective


def from_branch_protection(protection: Mapping[str, Any]) -> EffectiveRules:
    """Translate the legacy branch-protection object into the same shape."""
    effective = EffectiveRules(considered_rulesets=["<branch-protection>"])
    reviews = protection.get("required_pull_request_reviews")
    if reviews:
        effective.require_pull_request = True
        effective.require_code_owner_review = bool(
            reviews.get("require_code_owner_reviews")
        )
        effective.required_approving_review_count = int(
            reviews.get("required_approving_review_count") or 0
        )
        for group in ("users", "teams", "apps"):
            effective.bypass_actors.extend(
                _as_list((reviews.get("bypass_pull_request_allowances") or {}).get(group))
            )
    checks = protection.get("required_status_checks") or {}
    effective.require_branch_up_to_date = bool(checks.get("strict"))
    for check in _as_list(checks.get("checks")):
        if isinstance(check, Mapping):
            app_id = check.get("app_id")
            effective.required_checks[str(check.get("context", ""))] = (
                int(app_id) if app_id is not None else None
            )
        else:
            effective.required_checks[str(check)] = None
    for context in _as_list(checks.get("contexts")):
        effective.required_checks.setdefault(str(context), None)

    effective.block_force_push = not (
        protection.get("allow_force_pushes") or {}
    ).get("enabled", False)
    effective.block_deletion = not (
        protection.get("allow_deletions") or {}
    ).get("enabled", False)
    # `enforce_admins: false` means administrators bypass every rule above.
    if not (protection.get("enforce_admins") or {}).get("enabled", False):
        effective.bypass_actors.append({"actor_type": "RepositoryAdmin"})
    for group in ("users", "teams", "apps"):
        effective.bypass_actors.extend(
            _as_list((protection.get("restrictions") or {}).get(group))
        )
    return effective


def normalize(export: Mapping[str, Any], target_ref: str) -> EffectiveRules:
    """Accept either export shape and produce one internal form."""
    if "rulesets" in export:
        return from_rulesets(_as_list(export["rulesets"]), target_ref)
    if "required_status_checks" in export or "required_pull_request_reviews" in export:
        return from_branch_protection(export)
    raise RulesUnavailableError(
        "the export is neither a rulesets document nor a branch-protection object"
    )


def codeowners_patterns(path: Path = CODEOWNERS_PATH) -> list[str]:
    if not path.is_file():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if stripped:
            patterns.append(stripped.split()[0])
    return patterns


def codeowners_covers(target: str, patterns: Sequence[str]) -> bool:
    """Whether some CODEOWNERS pattern would claim ownership of a path."""
    normalized = target.lstrip("/")
    for pattern in patterns:
        candidate = pattern.lstrip("/")
        if candidate == "*":
            return True
        if candidate.endswith("/"):
            if normalized.startswith(candidate):
                return True
        elif normalized == candidate or normalized.startswith(f"{candidate}/"):
            return True
    return False


def verify(  # pylint: disable=too-many-locals,too-many-branches
    export: Mapping[str, Any], contract: Mapping[str, Any],
    *, patterns: Sequence[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``(failures, unavailable)`` for the exported rules.

    Two lists, not one: a rule the export contradicts is a *failure*, while a
    rule the export cannot speak to -- a required check whose integration
    identity is absent -- is *unavailable*. Collapsing them would let missing
    evidence read as a satisfied contract.
    """
    failures: list[str] = []
    unavailable: list[str] = []

    declared = contract["repository"]
    repository = export.get("repository") or {}
    if repository:
        if int(repository.get("id", -1)) != int(declared["id"]):
            failures.append(
                f"repository id is {repository.get('id')!r}, expected {declared['id']!r}"
            )
        if str(repository.get("full_name", "")) != str(declared["full_name"]):
            failures.append(
                f"repository is {repository.get('full_name')!r}, expected "
                f"{declared['full_name']!r}"
            )
    else:
        unavailable.append("the export carries no repository identity")

    target_ref = str(contract["target_ref"])
    effective = normalize(export, target_ref)
    if not effective.considered_rulesets:
        failures.append(
            f"no ACTIVE ruleset applies to {target_ref}"
            + (f" (inactive: {effective.inactive_rulesets})"
               if effective.inactive_rulesets else "")
        )

    rules = contract["rules"]
    for key, message in (
        ("require_pull_request", "pull requests are not required"),
        ("require_branch_up_to_date", "the branch need not be up to date before merge"),
        ("block_force_push", "force pushes are not blocked"),
        ("block_deletion", "branch deletion is not blocked"),
        ("require_code_owner_review", "code-owner review is not required"),
    ):
        if rules.get(key) and not getattr(effective, key):
            failures.append(message)

    wanted_reviews = int(rules.get("required_approving_review_count") or 0)
    if effective.required_approving_review_count < wanted_reviews:
        failures.append(
            f"required approving reviews is "
            f"{effective.required_approving_review_count}, expected at least "
            f"{wanted_reviews}"
        )

    if not rules.get("allow_bypass", False) and effective.bypass_actors:
        failures.append(
            f"{len(effective.bypass_actors)} bypass actor(s) can skip the rules"
        )

    expected_checks = {
        str(check["name"]): check.get("integration_id")
        for check in contract["required_status_checks"]
    }
    actual = effective.required_checks
    for missing in sorted(set(expected_checks) - set(actual)):
        failures.append(f"required check {missing!r} is not enforced")
    for extra in sorted(set(actual) - set(expected_checks)):
        failures.append(f"unexpected required check {extra!r}")
    for name, integration in sorted(expected_checks.items()):
        if name not in actual or integration is None:
            continue
        observed = actual[name]
        if observed is None:
            # Never fall back to name-only: any integration can publish a check
            # using a chosen name, so a name without an identity proves nothing.
            unavailable.append(
                f"required check {name!r} has no integration identity in the export"
            )
        elif int(observed) != int(integration):
            failures.append(
                f"required check {name!r} is published by integration {observed}, "
                f"expected {integration}"
            )

    owners = list(patterns if patterns is not None else codeowners_patterns())
    if not owners:
        failures.append("no CODEOWNERS patterns are defined")
    else:
        for target in contract.get("code_owner_paths") or []:
            if not codeowners_covers(str(target), owners):
                failures.append(f"CODEOWNERS does not cover {target}")

    return failures, unavailable


def _gh_api_json(endpoint: str) -> Any:
    """Read one GitHub API document through a fixed, read-only CLI command."""
    result = subprocess.run(  # nosec B603 - fixed argv, never a shell
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise RulesUnavailableError(
            f"GitHub API endpoint {endpoint!r} could not be read: "
            f"{result.stderr.strip()[:300]}"
        )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RulesUnavailableError(
            f"GitHub API endpoint {endpoint!r} did not return JSON: {exc}"
        ) from exc


def _expand_ruleset_summaries(
    repository: str,
    repository_document: Mapping[str, Any],
    summaries: Sequence[Mapping[str, Any]],
    fetch_detail: Callable[[str], Any],
) -> dict[str, Any]:
    """Bind repository identity and replace every summary with its full record."""
    repository_id = repository_document.get("id")
    full_name = repository_document.get("full_name")
    if (
        isinstance(repository_id, bool)
        or not isinstance(repository_id, int)
        or repository_id <= 0
        or not isinstance(full_name, str)
        or not full_name
    ):
        raise RulesUnavailableError("the repository identity response is incomplete")

    details: list[Mapping[str, Any]] = []
    seen_ids: set[int] = set()
    for summary in summaries:
        ruleset_id = summary.get("id")
        if (
            isinstance(ruleset_id, bool)
            or not isinstance(ruleset_id, int)
            or ruleset_id <= 0
        ):
            raise RulesUnavailableError("a ruleset summary has no valid integer id")
        if ruleset_id in seen_ids:
            raise RulesUnavailableError(f"ruleset id {ruleset_id} was returned twice")
        seen_ids.add(ruleset_id)

        endpoint = f"repos/{repository}/rulesets/{ruleset_id}"
        detail = fetch_detail(endpoint)
        if not isinstance(detail, Mapping) or detail.get("id") != ruleset_id:
            raise RulesUnavailableError(
                f"ruleset detail response did not match id {ruleset_id}"
            )
        details.append(detail)

    return {
        "repository": {"id": repository_id, "full_name": full_name},
        "rulesets": details,
    }


def fetch_export(repository: str) -> dict[str, Any]:
    """Fetch identity plus full rulesets; summary records are not authoritative."""
    if shutil.which("gh") is None:
        raise RulesUnavailableError("the GitHub CLI is not installed")

    repository_document = _gh_api_json(f"repos/{repository}")
    summaries = _gh_api_json(f"repos/{repository}/rulesets?per_page=100")
    if not isinstance(repository_document, Mapping):
        raise RulesUnavailableError("the repository identity response is not an object")
    if not isinstance(summaries, list) or not all(
        isinstance(summary, Mapping) for summary in summaries
    ):
        raise RulesUnavailableError("the ruleset summary response is not a list")

    return _expand_ruleset_summaries(
        repository,
        repository_document,
        summaries,
        _gh_api_json,
    )


def evaluate(
    export: Mapping[str, Any] | None, contract: Mapping[str, Any],
    *, reason: str | None = None,
) -> dict[str, Any]:
    """One gate result: verified, failed, or unavailable — never conflated."""
    if export is None:
        return {
            "status": STATUS_UNAVAILABLE,
            "reason": reason or "no repository rules export was provided",
            "failures": [], "unavailable": [],
        }
    failures, unavailable = verify(export, contract)
    if failures:
        status = STATUS_FAILED
    elif unavailable:
        status = STATUS_UNAVAILABLE
    else:
        status = STATUS_VERIFIED
    return {
        "status": status, "reason": None,
        "failures": failures, "unavailable": unavailable,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--export", help="path to an exported rules/protection JSON document")
    parser.add_argument(
        "--fetch", action="store_true",
        help="read the rules from GitHub (read-only; never writes settings)",
    )
    parser.add_argument("--json", action="store_true", help="emit the gate result as JSON")
    args = parser.parse_args(argv)

    contract = load_contract()
    export: dict[str, Any] | None = None
    reason: str | None = None
    try:
        if args.fetch:
            export = fetch_export(str(contract["repository"]["full_name"]))
        elif args.export:
            export = json.loads(Path(args.export).read_text(encoding="utf-8"))
        else:
            reason = "neither --export nor --fetch was given"
    except (RulesUnavailableError, OSError, json.JSONDecodeError) as exc:
        export, reason = None, str(exc)

    result = evaluate(export, contract, reason=reason)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"repository rules: {result['status']}")
        for problem in result["failures"] + result["unavailable"]:
            print(f"  - {problem}")
        if result["reason"]:
            print(f"  reason: {result['reason']}")
    return {
        STATUS_VERIFIED: EXIT_OK,
        STATUS_FAILED: EXIT_VIOLATIONS,
        STATUS_UNAVAILABLE: EXIT_UNAVAILABLE,
    }[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
