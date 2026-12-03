# Using Voscus with Claude Code

Voscus can check every action Claude Code takes **before it runs**, in your own
Claude Code session, with nothing else to run: no server, no account.

```bash
pip install voscus-cli
cd your-project
voscus init
```

Then restart Claude Code in that project. That's it.

## What happens

Before every **Bash**, **PowerShell**, **Write**, **Edit**, **MultiEdit** and
**NotebookEdit** call, Claude Code runs `voscus hook pre-tool-use`. Voscus looks
at what the call would actually do, the policy decides, the decision is recorded
in your project's audit trail, and Claude Code acts on it:

| Voscus decides | What you see |
|---|---|
| **ALLOW** | Nothing. Claude Code's own permission rules apply exactly as before. |
| **WARN** | The call runs; a short Voscus note tells you why it was flagged. |
| **ESCALATE** | Claude Code asks you, with Voscus's reason in the prompt. |
| **BLOCK** | The call is refused, and Claude is told why so it can change course. |

Voscus only ever **adds** checks: it never auto-approves anything, so it can't
make a session less safe than it was.

## What the default rules catch

| Decision | When |
|---|---|
| BLOCK | A credential (API key, token, private key) in a file being written or in a shell command |
| BLOCK | Recursively deleting the filesystem root, your home directory, or the project itself (`rm -rf /`, `rm -rf ~`, `Remove-Item -Recurse C:\`) |
| BLOCK | Touching `.voscus/`, where Voscus keeps its policy and audit trail |
| ESCALATE | Any other recursive delete (`rm -rf build`) |
| ESCALATE | Discarding work: `git reset --hard`, `git clean -f` |
| ESCALATE | Force pushes and history rewrites (`git push --force`, `git rebase`) |
| ESCALATE | `sudo`, `chmod 777` and similar |
| ESCALATE | Piping a download into an interpreter (`curl ... \| sh`) |
| ESCALATE | Writing outside the project, to sensitive files (`.env`, keys, CI and deploy config), or to Claude Code's own settings |
| WARN | Shell the analyser can't fully read (`$(...)`, backticks, here-docs) |

Everything else is ALLOW.

## Changing the rules

`voscus init` copies the policy to `.voscus/claude-code-policy.yaml`. Edit that
file: remove a rule, turn an ESCALATE into a BLOCK, or add your own. The hook
uses your copy when it exists. If the file is broken, every governed call is
blocked until you fix it (Voscus fails closed).

Claude itself cannot change the policy: anything touching `.voscus/` is blocked.

## The audit trail

Every decision is recorded in `.voscus/audit.db`, a hash-chained log where any
edit or deletion is detectable:

```bash
voscus audit log --db .voscus/audit.db
voscus audit log --db .voscus/audit.db --decision BLOCK
voscus audit log --db .voscus/audit.db --verify
```

No secret value is ever stored: shell commands are recorded only as a digest,
and file content is never recorded.

When Voscus escalated a call and you allowed it in Claude Code's prompt, the
call ran, so `voscus hook post-tool-use` records the approval as approved by
`claude-code-user` with provenance `cli_self_asserted` (a local, unauthenticated
approval, which is exactly what it was). A call you declined stays recorded as
pending.

## Files `voscus init` touches

- `.claude/settings.local.json`: adds the two hooks. Your existing settings and
  hooks are kept, and running `voscus init` again doesn't duplicate anything.
  This file is for you only and isn't committed.
- `.voscus/`: the policy copy and the audit database.
- `.gitignore` (in a Git repository): adds `.voscus/` and
  `.claude/settings.local.json` if missing.

To remove the hooks, run `voscus init --remove`. Your policy and audit trail
stay in `.voscus/`.

## Limits and good to know

- **The hook is tied to the Python that ran `voscus init`.** If you delete or
  move that virtual environment, the hook can no longer start. `voscus init`
  sets `"onFailure": "block"`, so Claude Code then **blocks** every governed
  call (with a "hook failed to start" message) rather than running it
  unchecked. Run `voscus init` again after reinstalling. This needs Claude Code
  2.1.295 or newer; older versions run the call when a hook fails to start.
- **Each check takes about half a second.** It runs a full policy evaluation and
  writes to the audit trail.
- **Shell analysis is deliberately conservative but not a sandbox.** Voscus reads
  the command text; it can't see what a script you run will do internally. For
  enforcement Claude can't route around, run the agent in the containment
  deployment (see [Phase 1 enforcement contract](phase1-enforcement-contract.md)).
- **Read-only tools are not checked.** Read, Grep and Glob don't change anything.
