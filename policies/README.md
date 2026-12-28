# HIPAA-oriented plan policy suite

Five gap-specific Rego policies with 18 test cases. This gate evaluates the saved Terraform JSON plan plus its configuration expression references. It does not claim to prove production HIPAA compliance.

| Policy file | Starter gap | HIPAA reference | Enforced condition |
|---|---|---|---|
| s3_kms.rego | GAP-01 | 164.312(a)(2)(iv) | Uploads and evidence SSE-KMS, rotating key, public access blocks |
| dynamodb_kms.rego | GAP-02 | 164.312(a)(2)(iv) | Intake table encryption with the designated rotating key |
| storage_recovery.rego | GAP-04 | 164.308(a)(7)(ii)(A) | Versioning and at least 30-day evidence GOVERNANCE retention |
| private_lambda.rego | GAP-05 | 164.312(e)(1) | Private-subnet and gateway endpoint references, limited HTTPS egress |
| api_audit.rego | GAP-08 | 164.312(b), 164.312(a)(1) | IAM authorization, bounded throttling and metadata access logs |

Each file has a separate `_test.rego` with a compliant fixture, a known noncompliant fixture, and a missing-resource failure. Missing required resources fail closed; unknown computed identifiers are checked using configuration references to the expected resource, not assumed secure. The real Terraform plan exposed the aggregate egress expression shape; three networking regressions exercise missing endpoint references, open CIDR egress, and declared ingress. Unknown computed ingress is accepted only if configuration declares no ingress and has no standalone ingress rules. The initial Terraform plan is the real integration test. The plan is not equivalent to live configuration evidence: runtime TLS, effective IAM permissions, CloudTrail delivery, actual network isolation, KMS key policy, recovery, and retention require independent verification. The five checks do not assess every aspect of the listed controls.

## Run locally

From the repo root after saving a plan:

```bash
bash scripts/policy-gate.sh hardened.tfplan
```

The script fails if OPA, Terraform, Python, or Conftest errors, or Conftest reports a denial. Raw Terraform plan JSON is stored only in a private temporary folder and removed on exit. Review the generated test result, resource-address summary and violation report before committing any artifacts. Never commit state, raw plans or credentials.

## Status

Code and unit fixture coverage authored; local OPA and real plan evaluation must pass before claiming successful enforcement. Later the GitHub Actions gate will run this same suite on PRs and before deployment.
