---
name: finish
description: Finish a change in this repo - targeted tests and lint, code and security review, then commit and push to a feature branch. Never merges to master.
argument-hint: "[branch-slug]"
disable-model-invocation: true
allowed-tools: Bash(git status *) Bash(git diff *) Bash(git add *) Bash(git commit *) Bash(git switch -c *) Bash(python3 scripts/review_scope.py *)
---

# Finish a change

Current branch: !`git branch --show-current`
Scope: !`python3 scripts/review_scope.py`
Branch slug (optional): $ARGUMENTS

1. **Branch.** If on `master`/`main`, create `feat/<slug>`, `fix/<slug>`,
   `docs/<slug>` or `test/<slug>` first. Never commit to master.
2. **Freeze scope.** If the list above includes files unrelated to this change,
   run `python3 scripts/review_scope.py <this change's files>` and use that result.
   Stage exactly those files (`git add -- <files>`, never `-A` or `.`).
3. **Tests and lint first.** If `TESTS_AND_CODE_REVIEW: yes`, run `test-runner`
   with the file list. Fix failures and re-run until green before any review.
   If it returns `TIER 3 NEEDED`, ask the user, then re-run it saying they approved.
4. **Review, in parallel** (one message), only once tests pass. Re-stage first.
   Pass each agent the file list, never "the branch" or "everything":
   - `code-reviewer` if `TESTS_AND_CODE_REVIEW: yes`;
   - `security-reviewer` if `SECURITY_REVIEW: yes`.
   An agent that errors or stops without a verdict counts as **not reviewed**:
   re-run it or stop and tell the user.
5. **Fix** confirmed high/critical/medium findings. Check low-confidence high or
   critical ones before dismissing them. Keep a one-line reason for each declined
   one. List low findings in the report; don't fix them unprompted.
6. **Re-verify.** Leave fixes unstaged, so `git diff -- <files>` is exactly the fix.
   Re-run affected tests through `test-runner`. If a fix changes behaviour, re-run
   only the reviewer that raised it, telling it to review `git diff -- <files>`.
   Skip re-review for typos, renames and comments. Then re-stage.
7. **Check before commit.** `git diff --cached --name-only` must equal the file
   list and `git diff --name-only -- <files>` must be empty. Otherwise stop.
8. **Commit.** `type(scope): imperative summary` (≤ 72 chars), types
   `feat|fix|refactor|test|docs|chore`. The body says *why*. One logical change.
9. **Push** with `git push -u origin <branch>`. No PR or merge unless asked.
   CI (`lint-test-build`, `docker-containment`, `phase1-release-evidence`) is the merge gate.
10. **Report** in under 10 lines: what changed, tests/lint, review verdicts and how
    each finding was handled, what was skipped and why, branch, what's left.
