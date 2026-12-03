# Security policy

Voscus is a security boundary for AI agents, so we treat vulnerabilities in it
seriously and appreciate responsible reports.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub:
go to the repository's **Security** tab and choose **Report a vulnerability**.

Include what you can of:

- the affected component (CLI, SDK, server route, guarded capability, containment);
- the version (`pip show voscus-cli`) or commit;
- steps to reproduce, and what an attacker gains (for example, an agent
  performing an action the policy should have blocked or escalated).

You can expect an acknowledgement within a few days. We will keep you informed
while we investigate and fix the issue, and credit you in the release notes
unless you prefer otherwise.

## Supported versions

Voscus is an early preview (`0.x`). Security fixes are made on the latest
release only.

## Scope

Especially relevant reports include anything that lets an agent:

- execute an action without a decision, or despite a BLOCK or an unresolved
  ESCALATE;
- resolve, forge or reuse an approval;
- alter or delete audit records without detection;
- reach a route, credential or capability outside its role.

What the containment boundary does and does not claim is defined in
[docs/phase1-enforcement-contract.md](docs/phase1-enforcement-contract.md).

## Verifying a release

Every file on PyPI carries an attestation that it was built by this
repository's `publish.yml` workflow, and the release container images are
pinned by digest and signed with Sigstore keyless signing (see
[docs/deployment.md](docs/deployment.md)).
