# AWS admission bootstrap

This directory is the repository half of the Phase 1 AWS admission control. It
does not claim that an AWS account is protected until the hook is installed and
the live negative tests have been retained as deployment evidence.

The control has two layers:

1. `admission-hook.yml` installs an enabled, `FAIL`-mode CloudFormation Lambda
   Hook for create/update of every `AWS::ECS::TaskDefinition`.
2. `admission_hook/handler.py` admits one application container only when its
   service name and digest-qualified GHCR reference exactly match
   `config/phase1_aws_admission.json`.

The hook is deliberately offline: it does not trust a caller-supplied signing
receipt and it does not depend on GHCR availability during deployment. The
protected signing workflow performs Sigstore verification; the admission policy
then pins those exact verified references. Any policy parse error, malformed
event, unknown service, tag, wrong digest, sidecar, or hook exception fails
closed.

## Bootstrap procedure

1. Run the protected `sign-release-images.yml` workflow on `master` and retain
   its verification artifact.
2. Package only `admission_hook/handler.py` as `handler.py` in a zip. Hash the
   zip and upload it to a versioned S3 bucket at
   `voscus/admission-hook/<sha256>.zip`.
3. Deploy `admission-hook.yml`, passing the exact JSON text from
   `config/phase1_aws_admission.json` and the content-addressed S3 location.
4. Deny workload deployers `ecs:RegisterTaskDefinition` and direct
   `ecs:UpdateService`; allow those operations only through the reviewed
   CloudFormation deployment role. An organization SCP or permissions boundary
   must also prevent creation of unreviewed task definitions outside that role.
5. Prove a conforming task definition succeeds and that a mutable tag, wrong
   digest, unknown service, forbidden agent service, and extra sidecar each fail.
   Export the hook configuration, IAM/SCP controls, CloudFormation events, image
   references, account/region, commit SHA, and timestamps into the production
   deployment attestation.

The hook cannot mediate direct ECS API calls. Without step 4, it is a deployment
lint rule rather than an admission boundary. The repository therefore reports
this external gate as unavailable until a real AWS target supplies both the live
hook evidence and the direct-API denial evidence.

## Storage boundary

The first hosted deployment remains blocked on native PostgreSQL support. RDS
is not a drop-in replacement for the current SQLite persistence layer. EFS may
hold governed workspace/Git state, but must not be used to host the SQLite
database.
