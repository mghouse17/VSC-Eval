# Action Types and Execution Scopes

Voscus Core uses two orthogonal enums to characterize every agent action before the decision engine evaluates it:

- **`ActionType`** — *what* the action does (6 universal categories)
- **`ExecutionScope`** — *how far* the action reaches (6 blast-radius levels)

Together they give the policy layer a compact, deterministic signal. `data_mutate + local` is a low-risk scratchpad write. `data_mutate + global` touches every tenant simultaneously and requires a different approval posture.

---

## ActionType

### `code_write`

**Definition.** The agent creates, modifies, or merges source code or documentation.

**Includes.** Pull request creation, commit push, branch merge, rebase, file rename inside a repository.

**Does not include.** CI pipeline configuration changes (use `config_change`), repository access changes (use `permission_grant`).

**Example use cases.**
- Opening a pull request that adds a new API endpoint
- Merging an approved infrastructure-as-code change
- Committing a hotfix directly to a release branch

**Domain mappings.**

| Domain | Raw action | `action_type` |
|---|---|---|
| github | `create_pr` | `code_write` |
| github | `merge_pr` | `code_write` |

---

### `config_change`

**Definition.** The agent modifies a configuration artifact that controls runtime behaviour, infrastructure topology, or deployment parameters.

**Includes.** Security group rules, firewall policies, CI/CD pipeline files, feature flags, environment variable overrides, DNS records, load balancer configuration.

**Does not include.** Source code changes (use `code_write`), changes that grant or revoke access rights (use `permission_grant`).

**Example use cases.**
- Restricting SSH ingress on a cloud security group to a VPN CIDR
- Enabling a feature flag in staging
- Updating a GitHub Actions workflow to add a lint step

**Domain mappings.**

| Domain | Raw action | `action_type` |
|---|---|---|
| github | `modify_workflow` | `config_change` |
| cloud | `update_security_group` | `config_change` |

---

### `data_access`

**Definition.** The agent reads data from a system without modifying it.

**Includes.** Record retrieval, report generation, log reads, audit trail queries, read-only API calls that return sensitive or regulated data.

**Does not include.** Any write, update, or delete (use `data_mutate`).

**Example use cases.**
- Fetching a customer credit profile for a loan eligibility check
- Reading an S3 bucket object for compliance review
- Querying a database for fraud-detection signals

**Domain mappings.**

| Domain | Raw action | `action_type` |
|---|---|---|
| banking | `view_customer_record` | `data_access` |
| cloud | `read_s3_bucket` | `data_access` |

---

### `data_mutate`

**Definition.** The agent writes, updates, or deletes persistent data.

**Includes.** Database record inserts, updates, and deletes; object storage writes and deletes; message queue publishes that trigger downstream state changes.

**Does not include.** Read-only operations (use `data_access`), access control changes on the data (use `permission_grant`).

**Example use cases.**
- Updating a customer mailing address after identity verification
- Deleting a deprecated S3 object under a data-retention policy
- Inserting a new transaction record into a ledger

**Domain mappings.**

| Domain | Raw action | `action_type` |
|---|---|---|
| banking | `update_customer_record` | `data_mutate` |
| cloud | `delete_s3_object` | `data_mutate` |

---

### `permission_grant`

**Definition.** The agent adds, modifies, or removes an access-control binding — who or what is allowed to do something.

**Includes.** IAM policy attachment, role assignment, repository collaborator changes, branch protection modifications, API key issuance, OAuth scope grants.

**Does not include.** Approval workflow decisions (use `governance_decision`), configuration changes that do not affect access rights (use `config_change`).

**Example use cases.**
- Attaching an AdministratorAccess IAM policy to a deployment role
- Adding an external collaborator to a private GitHub repository
- Modifying branch protection to require two reviewers

**Domain mappings.**

| Domain | Raw action | `action_type` |
|---|---|---|
| github | `change_branch_protection` | `permission_grant` |
| cloud | `change_iam_policy` | `permission_grant` |

---

### `governance_decision`

**Definition.** The agent records or executes a human-in-the-loop decision — an approval, rejection, escalation, or other resolution that moves a workflow forward.

**Includes.** Loan approvals and rejections, change-request approvals, incident escalations, compliance sign-offs, pull request approvals through the Voscus decision engine.

**Does not include.** The underlying code or data changes that follow the decision — those are separate `code_write` or `data_mutate` actions.

**Example use cases.**
- Approving a home loan application after underwriter review
- Rejecting a deployment request due to a failed security scan
- Escalating a fraud alert to a senior investigator

**Domain mappings.**

| Domain | Raw action | `action_type` |
|---|---|---|
| banking | `approve_loan` | `governance_decision` |
| banking | `reject_loan` | `governance_decision` |

---

## ExecutionScope

`execution_scope` captures the blast radius of an action. It is independent of `action_type` and is evaluated alongside it to score risk and determine approval policy.

| Scope | Blast radius | Typical examples |
|---|---|---|
| `local` | Single process or ephemeral workspace | Temp file write, in-memory state change, local test run |
| `repository` | One version-control repository | PR open/merge, branch push, workflow file edit |
| `tenant` | One customer account or business unit | Customer record update, tenant-scoped database write |
| `production` | Live production system shared by all tenants | Security group rule change, production config deploy |
| `organization` | All tenants or all accounts in an org | Org-wide IAM policy, global feature flag toggle |
| `global` | Cross-organization or infrastructure-level | Root DNS change, global CDN config, multi-region deploy |

### Composing scope with action type

The decision engine evaluates `action_type` and `execution_scope` together. Representative risk signals:

| `action_type` | `execution_scope` | Risk signal |
|---|---|---|
| `data_access` | `local` | Low — no persistent side effect |
| `data_access` | `global` | High — may expose cross-tenant data |
| `data_mutate` | `tenant` | Moderate — contained to one customer |
| `data_mutate` | `global` | Critical — affects all customers simultaneously |
| `permission_grant` | `repository` | Low-moderate — scoped to one repo |
| `permission_grant` | `organization` | High — grants access across the entire org |
| `governance_decision` | `tenant` | Moderate — one customer outcome |
| `config_change` | `production` | High — live system impact |

---

## Full Domain Mapping Table

| Domain | Raw action | `action_type` | Recommended `execution_scope` |
|---|---|---|---|
| github | `create_pr` | `code_write` | `repository` |
| github | `merge_pr` | `code_write` | `repository` |
| github | `modify_workflow` | `config_change` | `repository` |
| github | `change_branch_protection` | `permission_grant` | `repository` |
| banking | `view_customer_record` | `data_access` | `tenant` |
| banking | `update_customer_record` | `data_mutate` | `tenant` |
| banking | `approve_loan` | `governance_decision` | `tenant` |
| banking | `reject_loan` | `governance_decision` | `tenant` |
| cloud | `read_s3_bucket` | `data_access` | `tenant` |
| cloud | `delete_s3_object` | `data_mutate` | `tenant` |
| cloud | `change_iam_policy` | `permission_grant` | `organization` |
| cloud | `update_security_group` | `config_change` | `production` |
