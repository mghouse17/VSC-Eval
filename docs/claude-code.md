# Using Voscus with Claude Code

Voscus can check every action Claude Code takes **before it runs**, in your own
Claude Code session, with nothing else to run: no server, no account.

```bash
pip install voscus-cli
cd your-project
voscus init
```

Then start a new Claude Code session in that project. That's it.

To cover **every project you open in Claude Code** instead, install it once for
your user:

```bash
voscus init --user
```

This adds the hooks to `~/.claude/settings.json`. Each project still keeps its
own audit trail in its own `.voscus/` folder, created on first use.

## What happens

Before every **Bash**, **PowerShell**, **Write**, **Edit**, **MultiEdit**,
**NotebookEdit** and **MCP tool** call (`mcp__<server>__<tool>`, for example
GitHub, Slack or a deploy tool), Claude Code runs `voscus hook pre-tool-use`. Voscus looks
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
| BLOCK | A credential in an MCP tool's arguments |
| ESCALATE | High-impact MCP tools: names containing merge, push, deploy, delete, remove, drop, destroy, publish, release, revoke, grant, transfer, terminate, reset, purge, approve, close, archive and similar |
| WARN | Other MCP tools that change something: create, update, send, post, comment, run and similar |

MCP tools are classified by the verbs in their name (`merge_pull_request` is a
merge; `deployProject` is a deploy). Read-only MCP tools, and any MCP tool
Voscus can't classify, fall through to Claude Code's normal permission rules,
which ask before an MCP tool you haven't allowed. MCP arguments are recorded only
as a digest, because they can contain your data.

Everything else is ALLOW.

## Changing the rules

`voscus init` copies the policy to `.voscus/claude-code-policy.yaml` (with
`--user`, to `~/.voscus/claude-code-policy.yaml`). Edit that file: remove a rule,
turn an ESCALATE into a BLOCK, or add your own. The hook uses the project's
policy if there is one, otherwise yours, otherwise the bundled default. If the file is broken, every governed call is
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

With `--user`, the hooks go to `~/.claude/settings.json` instead, the policy to
`~/.voscus/`, and nothing is added to any project's `.gitignore`. Every
`.voscus/` folder Voscus creates contains its own `.gitignore`, so audit
databases are never committed by accident in either mode.

To remove the hooks, run `voscus init --remove` (or `voscus init --user --remove`).
Your policy and audit trail stay where they are.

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
- **What is not checked.** Read, Grep and Glob (they don't change anything, but
  Claude can still read files such as `.env`), and WebFetch and WebSearch.
- **It is a guardrail, not a lock.** Whoever is at the keyboard can remove the
  hooks or disable hooks in their Claude Code settings. Claude itself is asked
  before changing Claude Code's settings and is blocked from touching `.voscus/`.
