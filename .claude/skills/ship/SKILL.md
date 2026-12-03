---
name: ship
description: Finish a change in this repo - targeted tests and lint, code and security review, then commit and push to a feature branch. Use when asked to ship, commit, push, wrap up or "finish this". Never merges to master.
---

# Ship a change

1. **Branch.** If on `master`/`main`, create `feat/<slug>`, `fix/<slug>`,
   `docs/<slug>` or `test/<slug>` first. Never commit to master.
2. **Verify this change only, in parallel** (one message, multiple Agent calls). Pass
   every agent the explicit list of files changed for this change, never "the
   branch" or "everything":
   - `test-runner` with that file list (it picks tier 1/2/3 from what changed);
   - `code-reviewer` on those files' diff;
   - `security-reviewer` too if any changed path is under `src/voscus/routes/`,
     `approvals/`, `capabilities.py`, `policy_binding.py`, `db/`, `guarded_*/`,
     `github_gateway/`, `transport/`, `observers/`, `agent_runtime/`, `config.py`,
     `policies/`, `config/`, `containment/`, `Dockerfile*`, `docker-compose*`
     or `.github/workflows/`.
3. **Act on results.** Fix every confirmed high/medium finding; for anything you
   decline, keep a one-line reason for the report. Re-run only the test files that
   failed or that cover the fix, through `test-runner`. Do not re-run reviewers for
   trivial fixes. Don't repeat a full-suite run after a fix; CI re-runs it on push.
4. **Commit.** Conventional commit: `type(scope): imperative summary` (≤ 72 chars),
   types `feat|fix|refactor|test|docs|chore`. The body says *why*, not what. One
   logical change per commit.
5. **Push** the branch: `git push -u origin <branch>`. Do not open a PR or merge
   unless the user asked. CI (`lint-test-build`, `docker-containment`,
   `phase1-release-evidence`) is the merge gate.
6. **Report** in under 10 lines: what changed, tests/lint result, review verdicts
   with how each finding was handled, branch name, and what is left for the user.
