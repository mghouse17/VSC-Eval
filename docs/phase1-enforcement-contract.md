# Phase 1 enforcement contract

Normative. This document states what "every meaningful action passes through Voscus" means,
where it stops being true, and which tests hold each part of it up.

The machine-readable half lives in [`config/phase1_action_surface.yaml`](../config/phase1_action_surface.yaml).
Where the two could disagree, the YAML wins, because that is the one the tests read.

---

## 1. The invariant

> On the supported Phase 1 deployment, every **untrusted-agent-initiated** external mutation of the
> workspace, the Git repository, or an allowlisted GitHub repository enters through one of the
> declared typed Voscus mutation surfaces. No agent process possesses alternate mutation authority.

Three bounds are part of the claim, not footnotes to it. A reader who drops them is reading a
stronger claim than the one being made.

### 1.1 Trusted executors are the enforcement point, not subjects of it

`voscus`, `voscus-provider-gateway` and `voscus-git-transport` hold exactly the authority the agent
lacks. Voscus does not govern them; they *are* the governor. Nothing here claims an operator with a
shell on the host, a Docker administrator, or root is constrained by Voscus. They are not.

### 1.2 An authorized shell is one governed mutation

Voscus mediates the *decision to run a command*, not the syscalls the command then makes. A shell
that policy allowed can do anything its container permits. Its blast radius is bounded structurally,
by mounts and the shell policy — not by continued mediation.

### 1.3 That bound is structural, and already tested

The workspace executor mounts `/workspace/.git` **read-only**, so an authorized shell cannot mutate
Git metadata at all; only `voscus-git-transport` can. This is not a policy promise that could be
edited away — it is a mount mode, asserted against the *running* container by
`_assert_runtime_isolation` in `tests/test_containment_boundary.py`, and against the effective
merged topology by `scripts/validate_phase1_containment.py`.

### 1.4 Relationship to `docs/trust_boundary.md`

That document's invariant is about **payload provenance** — whether a connector actually observed the
facts it reports — and it explicitly disclaims runtime enforcement of that. This document is about
**action mediation**: which paths can reach the outside world. They are different claims about
different things, and neither is evidence for the other.

---

## 2. The mutation surface — 16 external mutations

| Family | Surface | Mutations |
| --- | --- | --- |
| Filesystem | `POST /filesystem/operations` | `write`, `delete`, `mkdir`, `rename`, `move` |
| Shell | `POST /shell/operations` | `run` |
| Git | `POST /git/operations` | `stage`, `commit`, `push` |
| GitHub | `POST /github/operations` | `create_pull_request`, `update_pull_request`, `merge_pull_request`, `delete_branch`, `update_repository_content`, `trigger_workflow`, `create_release` |

`read` is the only non-mutating operation in the entire surface.

Each family's vocabulary is owned by one Python enum, and each route **dispatches through a registry
keyed by that enum**. `tests/test_action_surface_contract.py` asserts the registry's keys equal the
enum exactly, per family. This is the authoritative binding: enum-keyed dispatch alone would not give
it, because a member with no handler is a runtime `KeyError` rather than an import error.

That test also proves each catalogued operation is genuinely reachable, by posting a **valid minimal
payload** and asserting the executor/builder seam recorded the call with no external effect. The
weaker phrasing — "the response was not `400 operation is not supported`" — would have been vacuous,
because `_filesystem_call` reads `path` *before* dispatching, so a payload omitting it fails earlier
and never reaches dispatch at all.

---

## 3. Route classification and the default-deny router

Route identity is the pair **(HTTP method, Flask rule)**, never the rule alone: `/sessions/<id>`,
`/runs/<id>` and `/executions/<id>` each carry both a read and a control-plane mutation, and a
rule-keyed catalog would give one classification to two different operations.

Five classifications: `agent_external_mutation`, `agent_control_plane`, `operator_only`,
`trusted_admin`, `webhook_ingress`.

`containment/nginx.conf` ends in `location / { return 404; }`. Before this, it ended in a catch-all
that proxied everything, so a route became agent-reachable the moment it was registered — which is
how **`/admin/reload-policy` came to be exposed to the sandboxed agent**.

**Behaviour change.** `/admin/reload-policy` now returns 404 through the router. Operators reload
policy with `docker compose exec` — see [`deployment.md`](deployment.md).

`/webhooks/github` is classified `webhook_ingress` and deliberately **not** exposed: the router
publishes to `127.0.0.1` only, so GitHub cannot deliver to it regardless, and a location would widen
the agent-reachable surface to buy nothing.

### The operator boundary is the credential, not the port

The router serves both the agent and the host operator. Port separation would buy nothing, because
the agent can reach any port nginx listens on. `tests/test_router_contract.py` therefore asserts the
agent's key is rejected on **every** operator route, presenting it in both header positions.

`GET /approvals/<approval_id>` is classified `agent_control_plane`, not `operator_only`: an agent
reads **its own** approval there (owning Action's `agent_id`; any other id is a non-disclosing 404)
to wait on the approval its `ESCALATE` created, and receives only the canonical envelope, while an
operator key still receives the full detail view. Listing and every resolution route (`approve`,
`reject`, `cancel`) remain `operator_only` and keep the rejection guarantee above, so an agent can
never resolve an approval. See [`approvals.md`](approvals.md#agent-read-access).

`tests/test_router_contract.py` also compares the config's locations against the catalog's projected
`router_location` set in both directions, and runs nginx's own location-selection algorithm over
every catalogued route — so a denied route cannot be reachable through some *other* location's
prefix.

---

## 4. Startup enforcement

`VOSCUS_PHASE1_ENFORCEMENT=true` makes `create_app` refuse any configuration that is not the
supported deployment. It is **opt-in**. Ordinary local development leaves it off and is
**nonconforming** — not production-safe by default, and not silently treated as such.

`VOSCUS_ENV` remains a label and is deliberately not consulted. One gate, not two overlapping notions
of "is this production".

Refusals: `role=all`; an invalid role; a reusable admin key; non-SHA-256 verifiers; any secret
supplied through the **environment** rather than a file; any *required* secret whose provenance is
**missing**; and any role holding a **forbidden** secret.

Validation is **per role**, against required/forbidden sets. A global "every secret present must be
file-backed" rule would happily accept an impeccably file-backed GitHub token held by the workspace
executor — which is exactly the separation the split roles exist to create.

| Role | Requires | Must not hold |
| --- | --- | --- |
| `workspace_executor` | agent keys, operator keys, shell HMAC | GitHub token, admin key |
| `provider_gateway` | agent keys, operator keys, GitHub token | shell HMAC, admin key |
| `git_transport_executor` | agent keys, Git HTTPS token *(path)* | GitHub token, shell HMAC, operator keys, admin key |

**Missing provenance is a failure, never an absence.** A value that reached the configuration without
passing through the loader has an origin nothing can vouch for, and "unknown" must not read as
"fine".

**The Git HTTPS token is checked differently because it is handled differently.** `config.py` never
loads its value — only the path to its secret file — so the token never enters the process and there
is no provenance record to inspect. Requiring the path to be present and absolute is what makes it
file-backed by construction. Inventing a provenance entry for it would be describing a record that
does not exist.

---

## 5. Deployment topology

`scripts/validate_phase1_containment.py` validates the **effective merged topology**
(`docker compose config --format json`), never the raw YAML. This is not a stylistic choice: the
containment guarantees live in an overlay that neutralises the base file (`ports: !reset []`), so a
change to `docker-compose.yml` alone can weaken the deployment while the overlay is untouched.
`tests/test_validate_phase1_containment.py` proves the difference with a third overlay that
republishes a backend port.

Exactly one port is published in the whole deployment: the router, on loopback.

---

## 6. What is proven live

`tests/test_containment_boundary.py -m docker` brings the real stack up and proves both halves.

**Negative authority**, by enumeration from the agent container: no workspace mount, no `.git`, no
database, no credentials beyond its own broker key, no provider egress, no backend TCP reachability,
no Git binary, no writable root. The honest form of this claim is bounded — "no alternate path *from
the agent container*" — and it is proven by enumeration, not asserted as a universal. The exhaustive
local and GitHub mutation matrices remain the broad mediator proof.

**One complete brokered mutation**, because negative authority alone would be satisfied by a broker
that refused all work:

1. a **create** through the SDK and router, graded `WARN` and applied with no human in the loop;
2. an **overwrite** of that same file, escalated by `fs-approval-overwrite`;
3. resolution with the **operator** credential through the provider gateway — which the agent cannot
   do;
4. a second agent run carrying the approval, which applies the overwrite and **replays** the create
   on its fixed idempotency key rather than repeating it;
5. verification from the **trusted side**: the workspace file holds the approved bytes, and the
   ledger shows Action → Decision(`ESCALATE`) → Approval(`approved`, with reviewer provenance) →
   Execution(`succeeded`) → audit, with **exactly one** execution bound to that approval.

Both gradings are asserted deliberately. A broker that escalated everything would be as wrong as one
that escalated nothing.

Runtime attestation uses `docker inspect` on the **running** containers, not parsed YAML. Static
configuration says what was requested; only the running container says what Docker built, and the
container is what an attacker meets.

---

## 7. Release evidence

`docker-containment` emits both Docker JUnit reports, the effective-topology digest and validation,
toolchain versions, the action-contract hash, and the commit/run/attempt binding, uploaded with
`if-no-files-found: error`.

`phase1-release-evidence` downloads that **same-run, same-attempt** artifact and
`scripts/release_evidence_manifest.py` requires both suites with their exact case sets, rejecting
missing, skipped, xfailed, duplicate, or extra cases. It hashes **every** enforcement source and
fails closed on a missing one — including both proof *modules*, since that is where the assertions
live, and `tests/docker_support.py`, which is what makes both suites non-skippable.

**Required checks: `lint-test-build`, `docker-containment`, `phase1-release-evidence`.**

---

## 8. Two completion levels

Phase 1 has **two** completion states, and conflating them is the failure this
section exists to prevent. Repository work being green says nothing about whether
the thing that got deployed is the thing that was reviewed.

### Repository-ready

Code, tests, Docker containment and release evidence are green, and every
governance contract is machine-readable with a fail-closed verifier:

| Contract | Verifier |
| --- | --- |
| `config/phase1_action_surface.yaml` | `tests/test_action_surface_contract.py` |
| `config/phase1_repository_rules.yaml` | `scripts/verify_repository_rules.py` |
| `config/phase1_admission_policy.yaml` | `scripts/verify_admission_policy.py` |
| `config/phase1_aws_admission.json` | `infra/aws/admission_hook/handler.py` and `tests/test_aws_ecs_admission.py` |
| image immutability + signatures | `scripts/verify_image_immutability.py` |
| network and secret controls | `scripts/verify_deployment_controls.py` |
| deployment attestation | `scripts/deployment_attestation.py` |
| release binding | `scripts/deployment_release_binding.py` |

### Deployment-verified

Every gate below is `verified` against the **real** deployment, and a
`phase1-release` binding exists. Until then the binding is typed
`repository-readiness` and carries `deployment_verified: false` — never omitted,
so absence cannot be mistaken for verification.

| Gate | Status here | Why |
| --- | --- | --- |
| Repository rules | **unavailable** | Both `/rulesets` and `/branches/*/protection` return `403 — Upgrade to GitHub Pro or make this repository public`. The token holds `admin: true`, so this is a **plan** limitation, not permissions. |
| Required checks enforced without bypass | **unavailable** | Same 403. The three checks (`lint-test-build`, `docker-containment`, `phase1-release-evidence`) do run on `master`, but no rule enforces them. |
| Immutable production images | **repository verified; deployment pending** | `docker-compose.release-images.yml` selects the published backend, agent, and byte-identical GHCR nginx mirror by immutable digest, and the PR4 containment/outage proofs run against that exact set on trusted CI. A real deployment must still attest that it ran the same digests. |
| Image signatures | **configured; execution pending** | `config/phase1_release_images.json` and `sign-release-images.yml` define one protected-master GitHub OIDC identity and require real Cosign sign+verify for all three digests. The workflow has not completed yet, so no signature is claimed. |
| Orchestrator admission control | **repository implemented; activation pending** | The AWS ECS CloudFormation Lambda Hook is enabled and fail-closed in the reviewed template, but no real AWS account has yet supplied hook configuration plus direct-ECS-API denial evidence. |
| Destination egress, cloud metadata, SSH agent, secret store | **unavailable** | Properties of the deployment platform. Docker network membership does **not** establish any of them. |
| Post-deployment attestation | **local only** | The attestation runs against the local Compose stack and derives the `local-containment` profile, which has a structural ceiling: it can never produce `deployment_verified: true`. |

**The Phase 1 exit criterion is therefore NOT fully complete.** The enforcement
boundary is proven in this repository; it has not been proven in a production
deployment, and no document here claims otherwise.

### Evidence layering

The three documents reference one another in **one direction only**, because a
mutual reference is unsatisfiable — hashing either document would change the
other:

```
release-evidence-manifest.json    (repository-level; NEVER rewritten after deployment)
        v  referenced by hash
deployment-attestation.json       (deployment-level; profile derived from evidence)
        v  both referenced by hash
deployment-release-binding.json   (the final record; may be signed)
```

### Remaining external prerequisites

None of these can be satisfied from this repository, and none is claimed:

- Branch protection or a ruleset on `master` — requires GitHub Pro or a public
  repository.
- A completed signing-workflow run covering all three release digests.
- Deployment of the AWS ECS Lambda Hook, plus IAM/SCP evidence that workload
  deployers cannot bypass it through direct ECS APIs.
- Positive and negative live Hook results retained with the AWS account,
  Region, commit, image digests, policy hash and timestamps.
- Host- or platform-level egress control, and a secret store with rotation.
