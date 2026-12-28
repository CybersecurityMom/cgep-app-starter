# Acme Health | CGE-P GRC Engineering Capstone

**Primary framework: HIPAA Security Rule**, with NIST SP 800-66 Rev. 2 implementation guidance. This fork of the [CGE-P starter](https://github.com/GRCEngClub/cgep-app-starter) governs a fictional Patient Intake API using synthetic data only. It demonstrates selected technical safeguards, not HIPAA certification or a production authorization.

## Four integrated layers

| Layer | Implementation | Observed verification |
|---|---|---|
| Infrastructure as Code | [Terraform](terraform/) and [state/identity bootstrap](bootstrap/) | 46 workload resources; [live verification](evidence/capstone/live-verification.json); successful authenticated synthetic request |
| Policy as Code | [Five Rego policies](policies/) and [policy gate](scripts/policy-gate.sh) | 18 passing unit tests; [green PR #1](https://github.com/CybersecurityMom/cgep-app-starter/pull/1) and [blocked PR #2](https://github.com/CybersecurityMom/cgep-app-starter/pull/2) |
| CI/CD and evidence | [GRC workflow](.github/workflows/grc-gate.yml) | [Main run 52388440160](https://github.com/CybersecurityMom/cgep-app-starter/actions/runs/52388440160): Plan, Policy check, Apply, Sign, Upload—all passed |
| OSCAL | [Component](oscal/components/patient-intake.json), [profile](oscal/profiles/cge-p-minimum.json), [local HIPAA catalog](oscal/catalogs/hipaa-security-rule.json), [resolved catalog](oscal/catalogs/cge-p-minimum-resolved.json) | Trestle validation and version-specific evidence linkage passed |

## Verify the submission

1. Read [WRITEUP.md](WRITEUP.md) for the framework decision, scope, trade-offs and deferred safeguards.
2. Examine the [passing](evidence/capstone/ci/passing/) and [rejected](evidence/capstone/ci/rejected/) CI results, including the [blocked merge proof](evidence/capstone/ci/merge-blocked.json).
3. From a clone of this fork, run the local policy fixtures and OSCAL validation. Trestle 5.2.2 uses OSCAL 1.2.1.

```bash
opa test -v policies/
bash scripts/validate-oscal.sh
```

4. Follow the OSCAL evidence links to the exact S3 object versions. Review the historical [chain verification](evidence/capstone/ci/deployment/chain-verification.txt) and [receipt](evidence/capstone/ci/deployment/receipt.json). To verify live, use AWS CLI and Cosign with an authorized temporary AWS identity that has version-specific read, retention read and appropriate KMS decrypt permissions. The bucket is deliberately private; do not grant public access.

```bash
EVIDENCE=evidence/capstone/ci/deployment
RUN=52388440160
COMMIT=$(gh run view "$RUN" --repo CybersecurityMom/cgep-app-starter --json headSha --jq '.headSha')
VAULT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["vault"])' "$EVIDENCE/receipt.json")
bash scripts/verify-evidence.sh "$EVIDENCE" "$VAULT" "$RUN" 1 "$COMMIT"
```

Expected final line while the referenced retention is active: `CHAIN INTACT`. The recorded verification is point-in-time; later retrieval requires retained object versions and a usable encryption key. Contact the repository owner for authorized access if needed. Public receipt identifiers are pointers, not credentials.

## Cost and deployment boundary

The starter was deployed and destroyed. The hardened workload and bootstrap are retained for assessment; resource use can consume free-plan credits. The automated main-branch deployment is intentionally restricted to no-op or an approved in-place API audit log-retention update; the initial full deployment was reviewed and applied locally. Do not redeploy or destroy infrastructure just to review the evidence, and never publish Terraform state, raw plans, credentials, patient records or signed requests. See the write-up for retention and cleanup considerations.

Course: [Capstone brief](https://github.com/GRCEngClub/cgep-labs/blob/main/guides/07_01_capstone_brief.md). Upstream starter license: MIT.
