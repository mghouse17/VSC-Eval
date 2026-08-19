"""The repository-rules contract is verified against an export, never assumed.

Everything here is a pure comparison against a JSON document. No test contacts
GitHub: results must not depend on whose machine they run on, or on a network.

The gate this suite guards is currently **unavailable on this repository** — both
`/rulesets` and `/branches/*/protection` return 403 "Upgrade to GitHub Pro or
make this repository public" even for an admin token, because the repository is
private on a free plan. That is why the verifier's three-valued result matters
more than usual: the honest answer here is `unavailable`, and a suite that could
only say pass/fail would have to lie.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_repository_rules as rules  # noqa: E402

CONTRACT = rules.load_contract()
TARGET_REF = CONTRACT["target_ref"]
ACTIONS_APP_ID = 15368


def conforming_ruleset() -> dict:
    """One active ruleset that satisfies the contract exactly."""
    return {
        "name": "phase1-release",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": [TARGET_REF], "exclude": []}},
        "rules": [
            {"type": "pull_request", "parameters": {
                "require_code_owner_review": True,
                "required_approving_review_count": 1,
            }},
            {"type": "non_fast_forward"},
            {"type": "deletion"},
            {"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": True,
                "required_status_checks": [
                    {"context": check["name"], "integration_id": ACTIONS_APP_ID}
                    for check in CONTRACT["required_status_checks"]
                ],
            }},
        ],
    }


def conforming_export(**overrides) -> dict:
    export = {
        "repository": {
            "id": CONTRACT["repository"]["id"],
            "full_name": CONTRACT["repository"]["full_name"],
        },
        "rulesets": [conforming_ruleset()],
    }
    export.update(overrides)
    return export


def verify(export, **kwargs):
    return rules.verify(export, CONTRACT, **kwargs)


# ---------------------------------------------------------------------------
# The control
# ---------------------------------------------------------------------------


def test_a_conforming_export_is_accepted():
    """Without this, every rejection below could be passing for the wrong reason."""
    failures, unavailable = verify(conforming_export())
    assert failures == []
    assert unavailable == []


def test_ruleset_summaries_are_expanded_and_repository_identity_is_bound():
    detail = {**conforming_ruleset(), "id": 41}
    endpoints = []

    def fetch_detail(endpoint):
        endpoints.append(endpoint)
        return detail

    export = rules._expand_ruleset_summaries(  # pylint: disable=protected-access
        "mghouse17/VoscusMaster",
        {
            "id": CONTRACT["repository"]["id"],
            "full_name": CONTRACT["repository"]["full_name"],
        },
        [{"id": 41, "name": "summary without rules"}],
        fetch_detail,
    )

    assert endpoints == ["repos/mghouse17/VoscusMaster/rulesets/41"]
    assert export["repository"] == CONTRACT["repository"]
    assert export["rulesets"] == [detail]
    assert verify(export) == ([], [])


@pytest.mark.parametrize(
    ("summaries", "detail"),
    [
        ([{"name": "missing id"}], None),
        ([{"id": 41}, {"id": 41}], {"id": 41}),
        ([{"id": 41}], {"id": 42}),
    ],
)
def test_ruleset_summary_expansion_rejects_untrustworthy_records(summaries, detail):
    with pytest.raises(rules.RulesUnavailableError):
        rules._expand_ruleset_summaries(  # pylint: disable=protected-access
            "mghouse17/VoscusMaster",
            {
                "id": CONTRACT["repository"]["id"],
                "full_name": CONTRACT["repository"]["full_name"],
            },
            summaries,
            lambda _endpoint: detail,
        )


def test_the_contract_targets_the_branch_that_actually_exists():
    """PR4's docs told operators to protect `main`, which does not exist here.

    Pinned so the contract cannot drift back to a branch nobody can protect.
    """
    assert CONTRACT["release_branch"] == "master"
    assert CONTRACT["target_ref"] == "refs/heads/master"


def test_the_contract_binds_the_immutable_repository_id():
    """A rename changes full_name; the numeric id is the real identity."""
    assert isinstance(CONTRACT["repository"]["id"], int)
    assert CONTRACT["repository"]["full_name"] == "mghouse17/VoscusMaster"


# ---------------------------------------------------------------------------
# Rule weakenings
# ---------------------------------------------------------------------------


def _without_rule(kind: str) -> dict:
    export = conforming_export()
    export["rulesets"][0]["rules"] = [
        rule for rule in export["rulesets"][0]["rules"] if rule["type"] != kind
    ]
    return export


@pytest.mark.parametrize(
    "kind,expected",
    [("pull_request", "pull requests are not required"),
     ("non_fast_forward", "force pushes are not blocked"),
     ("deletion", "branch deletion is not blocked")],
)
def test_a_missing_rule_is_rejected(kind, expected):
    failures, _ = verify(_without_rule(kind))
    assert expected in failures


def test_a_branch_that_need_not_be_up_to_date_is_rejected():
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["strict_required_status_checks_policy"] = False
    failures, _ = verify(export)
    assert "the branch need not be up to date before merge" in failures


def test_code_owner_review_not_required_is_rejected():
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "pull_request":
            rule["parameters"]["require_code_owner_review"] = False
    failures, _ = verify(export)
    assert "code-owner review is not required" in failures


def test_too_few_approving_reviews_is_rejected():
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "pull_request":
            rule["parameters"]["required_approving_review_count"] = 0
    failures, _ = verify(export)
    assert any("approving reviews" in failure for failure in failures)


@pytest.mark.parametrize(
    "actor",
    [{"actor_type": "OrganizationAdmin"},
     {"actor_type": "RepositoryRole", "actor_id": 5},
     {"actor_type": "Integration", "actor_id": 1}],
    ids=["org-admin", "repo-role", "integration"],
)
def test_any_bypass_actor_is_rejected(actor):
    """Including administrators. A bypass granted anywhere is a bypass."""
    export = conforming_export()
    export["rulesets"][0]["bypass_actors"] = [actor]
    failures, _ = verify(export)
    assert any("bypass actor" in failure for failure in failures)


# ---------------------------------------------------------------------------
# Effective result across every applicable ruleset
# ---------------------------------------------------------------------------


def test_an_inactive_ruleset_does_not_count_as_enforcement():
    """`evaluate` reports violations without blocking a merge."""
    export = conforming_export()
    export["rulesets"][0]["enforcement"] = "evaluate"
    failures, _ = verify(export)
    assert any("no ACTIVE ruleset applies" in failure for failure in failures)


def test_a_ruleset_targeting_another_branch_does_not_satisfy_the_contract():
    export = conforming_export()
    export["rulesets"][0]["conditions"]["ref_name"]["include"] = ["refs/heads/other"]
    failures, _ = verify(export)
    assert any("no ACTIVE ruleset applies" in failure for failure in failures)


def test_the_release_branch_being_explicitly_excluded_is_rejected():
    export = conforming_export()
    export["rulesets"][0]["conditions"]["ref_name"] = {
        "include": ["~ALL"], "exclude": [TARGET_REF],
    }
    failures, _ = verify(export)
    assert any("no ACTIVE ruleset applies" in failure for failure in failures)


def test_a_permissive_sibling_ruleset_is_not_masked_by_a_strict_one():
    """The headline reason this evaluates the EFFECTIVE result.

    A strict ruleset and a permissive one both apply to the branch. GitHub
    evaluates both, and the bypass in the second is real. A verifier that
    stopped at the first conforming object would call this protected.
    """
    export = conforming_export()
    export["rulesets"].append({
        "name": "legacy-escape-hatch",
        "enforcement": "active",
        "bypass_actors": [{"actor_type": "RepositoryAdmin"}],
        "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}},
        "rules": [],
    })
    failures, _ = verify(export)
    assert any("bypass actor" in failure for failure in failures)


def test_rules_split_across_two_active_rulesets_are_unioned():
    """Satisfying the contract across two rulesets is legitimate."""
    export = conforming_export()
    first = export["rulesets"][0]
    second = {
        "name": "phase1-checks", "enforcement": "active", "bypass_actors": [],
        "conditions": {"ref_name": {"include": [TARGET_REF], "exclude": []}},
        "rules": [rule for rule in first["rules"] if rule["type"] != "pull_request"],
    }
    first["rules"] = [rule for rule in first["rules"] if rule["type"] == "pull_request"]
    export["rulesets"].append(second)
    failures, unavailable = verify(export)
    assert failures == [] and unavailable == []


# ---------------------------------------------------------------------------
# Required checks and their integration identity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check", [c["name"] for c in CONTRACT["required_status_checks"]]
)
def test_a_missing_required_check_is_rejected(check):
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"] = [
                entry for entry in rule["parameters"]["required_status_checks"]
                if entry["context"] != check
            ]
    failures, _ = verify(export)
    assert f"required check {check!r} is not enforced" in failures


def test_an_extra_required_check_is_rejected():
    """Extra checks mean the deployed rule is not the one reviewed here."""
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"].append(
                {"context": "something-else", "integration_id": ACTIONS_APP_ID}
            )
    failures, _ = verify(export)
    assert any("unexpected required check" in failure for failure in failures)


def test_a_check_from_the_wrong_integration_is_rejected():
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"][0]["integration_id"] = 99999
    failures, _ = verify(export)
    assert any("published by integration" in failure for failure in failures)


def test_a_check_without_an_integration_identity_is_unavailable_not_accepted():
    """Never fall back to name-only.

    Any integration can publish a status check under a chosen name, so a name
    with no identity behind it is missing evidence — not a satisfied rule.
    """
    export = conforming_export()
    for rule in export["rulesets"][0]["rules"]:
        if rule["type"] == "required_status_checks":
            for entry in rule["parameters"]["required_status_checks"]:
                entry.pop("integration_id")
    failures, unavailable = verify(export)
    assert failures == []
    assert len(unavailable) == len(CONTRACT["required_status_checks"])
    assert all("integration identity" in item for item in unavailable)
    # And the gate as a whole must not read as verified.
    assert rules.evaluate(export, CONTRACT)["status"] == rules.STATUS_UNAVAILABLE


# ---------------------------------------------------------------------------
# Repository identity
# ---------------------------------------------------------------------------


def test_a_different_repository_id_is_rejected():
    export = conforming_export()
    export["repository"]["id"] = 1
    failures, _ = verify(export)
    assert any("repository id is" in failure for failure in failures)


def test_a_renamed_repository_is_rejected():
    export = conforming_export()
    export["repository"]["full_name"] = "someone-else/VoscusMaster"
    failures, _ = verify(export)
    assert any("repository is" in failure for failure in failures)


def test_an_export_without_repository_identity_is_unavailable():
    export = conforming_export()
    del export["repository"]
    failures, unavailable = verify(export)
    assert failures == []
    assert any("no repository identity" in item for item in unavailable)


# ---------------------------------------------------------------------------
# The legacy branch-protection shape
# ---------------------------------------------------------------------------


def branch_protection(**overrides) -> dict:
    export = {
        "repository": {
            "id": CONTRACT["repository"]["id"],
            "full_name": CONTRACT["repository"]["full_name"],
        },
        "required_pull_request_reviews": {
            "require_code_owner_reviews": True,
            "required_approving_review_count": 1,
            "bypass_pull_request_allowances": {"users": [], "teams": [], "apps": []},
        },
        "required_status_checks": {
            "strict": True,
            "checks": [
                {"context": check["name"], "app_id": ACTIONS_APP_ID}
                for check in CONTRACT["required_status_checks"]
            ],
        },
        "enforce_admins": {"enabled": True},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "restrictions": {"users": [], "teams": [], "apps": []},
    }
    export.update(overrides)
    return export


def test_the_legacy_branch_protection_shape_is_accepted():
    failures, unavailable = verify(branch_protection())
    assert failures == [] and unavailable == []


def test_administrators_exempt_from_protection_is_a_bypass():
    """`enforce_admins: false` means every rule above is optional for admins."""
    export = branch_protection(enforce_admins={"enabled": False})
    failures, _ = verify(export)
    assert any("bypass actor" in failure for failure in failures)


@pytest.mark.parametrize(
    "field,message",
    [("allow_force_pushes", "force pushes are not blocked"),
     ("allow_deletions", "branch deletion is not blocked")],
)
def test_legacy_force_push_and_deletion_are_checked(field, message):
    export = branch_protection(**{field: {"enabled": True}})
    failures, _ = verify(export)
    assert message in failures


def test_an_unrecognisable_export_is_unavailable_not_a_pass():
    with pytest.raises(rules.RulesUnavailableError):
        rules.normalize({"something": "else"}, TARGET_REF)


# ---------------------------------------------------------------------------
# CODEOWNERS coverage
# ---------------------------------------------------------------------------


def test_codeowners_covers_every_declared_security_sensitive_path():
    """A code-owner rule that no pattern matches could never trigger."""
    patterns = rules.codeowners_patterns()
    assert patterns, "CODEOWNERS is missing or empty"
    uncovered = [
        target for target in CONTRACT["code_owner_paths"]
        if not rules.codeowners_covers(str(target), patterns)
    ]
    assert uncovered == []


def test_a_missing_codeowners_file_is_rejected():
    failures, _ = verify(conforming_export(), patterns=[])
    assert "no CODEOWNERS patterns are defined" in failures


def test_an_uncovered_security_sensitive_path_is_rejected():
    """Only the catch-all removed, so coverage must come from explicit rules."""
    patterns = [p for p in rules.codeowners_patterns() if p != "*"]
    patterns = [p for p in patterns if "containment" not in p]
    failures, _ = verify(conforming_export(), patterns=patterns)
    assert any("CODEOWNERS does not cover" in failure for failure in failures)


# ---------------------------------------------------------------------------
# Gate semantics
# ---------------------------------------------------------------------------


def test_a_conforming_export_yields_a_verified_gate():
    assert rules.evaluate(conforming_export(), CONTRACT)["status"] == rules.STATUS_VERIFIED


def test_a_contradicted_contract_yields_failed_not_unavailable():
    """`failed` and `unavailable` describe different worlds and must not merge."""
    result = rules.evaluate(_without_rule("deletion"), CONTRACT)
    assert result["status"] == rules.STATUS_FAILED


def test_no_export_yields_unavailable_with_a_reason():
    result = rules.evaluate(None, CONTRACT, reason="403 from the rules API")
    assert result["status"] == rules.STATUS_UNAVAILABLE
    assert "403" in result["reason"]


def test_the_cli_exit_codes_separate_the_three_outcomes(tmp_path, capsys):
    export = tmp_path / "export.json"
    export.write_text(json.dumps(conforming_export()), encoding="utf-8")
    assert rules.main(["--export", str(export), "--json"]) == rules.EXIT_OK

    export.write_text(json.dumps(_without_rule("deletion")), encoding="utf-8")
    assert rules.main(["--export", str(export)]) == rules.EXIT_VIOLATIONS

    # Neither --export nor --fetch: nothing can be concluded.
    assert rules.main([]) == rules.EXIT_UNAVAILABLE
    assert "unavailable" in capsys.readouterr().out


def test_no_test_in_this_suite_contacts_github():
    """Results must not depend on network, credentials, or plan tier.

    Checked structurally with the AST rather than by searching the source text:
    a substring search would match this guard's own assertion and pass for the
    wrong reason. This function excludes itself for the same reason.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "test_no_test_in_this_suite_contacts_github":
            continue
        if isinstance(node, ast.Call):
            target = node.func
            name = getattr(target, "attr", getattr(target, "id", ""))
            if name in {"fetch_export", "run", "check_output", "urlopen"}:
                offenders.append(f"{name} called at line {node.lineno}")
    assert offenders == [], offenders
