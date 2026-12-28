# Capstone CI bootstrap

A separate Terraform root provisions a versioned, private SSE-S3 state bucket and a tightly scoped read-only GitHub OIDC planning role. It references the GitHub identity provider created in Lab 4.3; it does not replace or edit that provider or the existing labs' role/vault.

The state bucket is **not** the evidence vault. Terraform state must remain mutable and private; the evidence vault is versioned, KMS-encrypted and object-locked. The CI plan role reads one exact state key, reads limited infrastructure-configuration APIs, and cannot apply the workload. It intentionally has no DynamoDB data reads, S3 evidence object reads/writes, KMS decrypt, or infrastructure writes. Some configuration read APIs are account/region scoped due to AWS resource-level IAM limitations. After the first deployment, test state-refresh permissions before widening them.

The trust accepts the exact capstone repository's PR and main subjects, both legacy and immutable-ID forms. Only same-repository PRs are eligible in the planned workflow. Do not run credentials on untrusted fork code. A separate main-only deployment role and explicit deployment approval will be designed and reviewed before enabling apply; this bootstrap does not supply deployment permission.

The bootstrap state remains local and excluded from Git. Keep an approved private backup. An S3 state backend and locking will be configured after bootstrap review and provisioning. Do not apply this plan until the sandbox account and cost constraints have been confirmed. AWS Free Plan remains unchanged.

## Local validation

Use Terraform >= 1.10. Pass the actual GitHub owner and repository numeric IDs from the authenticated GitHub CLI. Do not copy any AWS credentials or account-specific output into public GitHub files.

```bash
terraform -chdir=bootstrap init
terraform -chdir=bootstrap validate
```

Plan only until reviewed. Never upload a state file or binary plan to GitHub.
