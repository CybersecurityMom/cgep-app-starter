# Acme Health | Capstone implementation and evidence write-up

**Primary framework:** HIPAA Security Rule. This fictional patient-intake API is evaluated against selected technical safeguards with implementation guidance from NIST SP 800-66 Rev. 2. It processes synthetic test records only. This educational demonstration is not a HIPAA compliance determination, certification, production deployment, or legal opinion.

**Status:** The starter was deployed and cleaned up. The hardened 46-resource workload was applied and verified using synthetic data; all five policies passed 18 unit tests. A compliant PR merged and an intentionally noncompliant PR was blocked. The main-branch five-stage pipeline subsequently passed, a signed S3 bundle was independently verified, and the HIPAA OSCAL component, profile, catalog and resolved catalog passed Trestle validation. Updated December 28, 2026 (Eastern time). Final submission and agreed retention/cleanup are separate closeout steps.

## 1. Starter baseline and cost boundary

The original starter was deployed in `us-east-2` and accepted a synthetic intake request. The observed Terraform summary reported 21 resources created and subsequently 21 destroyed; the cleanup check found no remaining Terraform state resources and zero matching Lambda functions. Review the locally captured starter smoke-test and cleanup evidence before publishing; no real patient records or access credentials are permitted in the repository.

The AWS Free Plan must be retained. Do not upgrade billing or bypass organization restrictions. The hardened infrastructure uses no NAT gateway or paid interface endpoints. A single customer-managed KMS key minimizes key storage charges but is a metered service; deployment is subject to available free-plan credits and explicit approval. Object storage, API requests, monitoring/log ingestion and other cloud operations can be metered. A Terraform plan alone does not provision the planned resources. Stop if service permission or budget limits prevent safe deployment.

## 2. Control design and gap mapping

| Starter gap | Selected HIPAA reference | Implementation | Status |
|---|---|---|---|
| GAP-01: uploads encryption | 164.312(a)(2)(iv) | SSE-KMS using the customer-managed key; public access blocked; bucket policy denies incompatible explicit encryption requests. | Implemented; live safeguards verified |
| GAP-02: submissions encryption | 164.312(a)(2)(iv) | DynamoDB server-side encryption with the same customer-managed KMS key and automatic key rotation. | Implemented; live safeguards verified |
| GAP-03: storage transport | 164.312(e)(1) | Explicit deny of non-TLS S3 requests for uploads and evidence. | Implemented; live safeguards verified |
| GAP-04: object recovery | 164.308(a)(7)(ii)(A) | Upload versioning supports recovery; does not substitute for a tested backup and restoration plan. | Versioning verified; restore test deferred |
| GAP-05: network isolation | 164.312(e)(1), supporting design | Place Lambda in existing private subnets; no internet route; HTTPS egress to S3 and DynamoDB gateway endpoints. This is network isolation, not standalone proof of encryption in transit. | Implemented; live safeguards verified |
| GAP-06: availability and tracing | Supporting availability/risk analysis | Defer reserved concurrency, DLQ and X-Ray; synchronous HTTP invocation and a small synthetic workload; production resilience requires additional design. | Deferred |
| GAP-07: excessive data permissions | 164.312(a)(1) | Lambda data access limited to DynamoDB PutItem, S3 PutObject under uploads/, KMS GenerateDataKey via regional S3, and KMS Decrypt solely via regional DynamoDB for the exact table and account; managed VPC execution role supports ENI and logging operations. | Implemented; live safeguards verified |
| GAP-08: API visibility and abuse controls | 164.312(b); 164.312(a)(1) | Metadata-only HTTP API access logs, short log retention, throttling, IAM-authorized intake. WAF deferred; HTTP API authentication is IAM-based for the lab, not a production patient identity system. | Selected safeguards verified; WAF deferred |
| Evidence provenance and audit | 164.312(b), 164.312(c)(1) | KMS-encrypted dedicated evidence vault, versioning, 30-day governance retention, multi-region management CloudTrail and digest validation; keyless signing and version-specific verification. | Signed chain independently verified |

## 3. Design decisions and limitations

- Reuse the starter VPC rather than creating a second VPC. Gateway endpoints route private application connections to S3 and DynamoDB without a NAT gateway or hourly endpoint charges. For the lab, IAM data permissions restrict the actual operations. Production requires a more extensive network, identity, key-policy and endpoint-policy review.
- Use one rotating KMS key for the workload and evidence to control cost. Production should evaluate independent evidence keys, security-account custody and stronger separation of administrative duties. Scheduled key deletion makes retained evidence unreadable; do not destroy the key before verification and agreed retention are complete.
- Use 30-day S3 GOVERNANCE Object Lock, not COMPLIANCE retention. Authorized administrators may bypass governance under a controlled cleanup process. Store signed bundles and exact version receipts, not raw credentials or Terraform state.
- CloudTrail records management events with log-file validation; this is not a full data-event audit. Its dedicated log bucket uses SSE-S3. API log retention was increased from seven to fourteen days via the gated main run; seven-day Lambda log retention is a lab-only choice, not a determination of legally sufficient retention.
- Require AWS IAM-signed API requests; the original unauthenticated smoke test will no longer be accepted. Use only synthetic records and do not publish endpoint details or signed requests.
- Security Hub, GCP Org Policy, and other paid or unavailable managed services are not part of deployment.
- The GitHub Actions gate evaluates Terraform plans, enforces tested Rego policies, restricts deployment to approved main-branch runs, signs evidence with Cosign keyless OIDC, and uploads to the dedicated vault. Remote Terraform state must remain outside the locked evidence vault and be tightly access-controlled.
- The OSCAL component and selected-control catalog/profile reference actual Terraform resources, policy files and exact independently verified evidence versions. GOVERNANCE retention is time-bound and not a claim that privileged administrators cannot bypass it.

## 4. Verification milestones

The first saved hardened plan contained 46 managed resource entries. OPA reported 18/18 passing tests, and Conftest accepted the actual plan with no failures. A networking regression was found and corrected during integration: Terraform represents computed security group egress references as an aggregate expression, not a nested list. Three extra regression fixtures reject missing expected endpoint references, unrestricted CIDR egress and declared ingress.

The separate bootstrap plan and apply reported eight resources added with no changes or destruction. The S3 backend initialized successfully; versioning, encryption, public-access controls and the read-only GitHub OIDC plan role were provisioned. That initial bootstrap was state and CI infrastructure only; the hardened workload was deployed and verified subsequently. Repository variables were configured on the learner's fork, not the upstream course repository. No account upgrade was authorized.

Live verification reached the IAM-authorized API, but DynamoDB returned a KMS Decrypt denial on PutItem. The remediation adds only the named KMS Decrypt action constrained by the capstone key, DynamoDB regional service, table encryption context and account. The corrected plan changed only the Lambda inline IAM policy; the rerun returned HTTP 200, persisted a synthetic record and stored its synthetic attachment with customer-managed encryption and versioning. All 46 managed baseline resources were tracked and all live safeguard checks passed.

The initial PR workflow has Plan and Policy check steps only. It intentionally has no AWS write permission. Pull request [#1](https://github.com/CybersecurityMom/cgep-app-starter/pull/1) passed [run 52213920199](https://github.com/CybersecurityMom/cgep-app-starter/actions/runs/52213920199) and was merged. Required status checks were enforced on main, including for admins. Pull request [#2](https://github.com/CybersecurityMom/cgep-app-starter/pull/2) intentionally disabled KMS rotation. [Run 52214276981](https://github.com/CybersecurityMom/cgep-app-starter/actions/runs/52214276981) passed Plan and all 18 fixture tests but failed Policy check with three control denials (uploads, vault, and DynamoDB). GitHub reported BLOCKED. Both artifacts were downloaded and the rejected PR was closed without merge. No noncompliant infrastructure was deployed. The main-only deployment role is designed to refresh state, take an exact S3 state lock, update only the existing API log retention setting, and append signed objects to the dedicated evidence prefix. It cannot provision or destroy the workload, mutate IAM roles, read application records, or bypass retention. Broader future infrastructure changes require a separately reviewed privileged deployment decision. The first workload provisioning was performed manually from a passing plan.

- [x] Starter synthetic intake and Terraform cleanup demonstrated by terminal output.
- [x] Terraform format, validation and reviewed hardened plan (46 managed resource entries).
- [x] Five Rego policy modules, 18/18 unit tests and live Terraform plan accepted by fail-closed Conftest gate.
- [x] Read-only CI trust and private S3 remote-state bootstrap; terraform init successful.
- [x] Main-only deployment identity and bounded deployment within account constraints.
- [x] Green merged PR #1 and red blocked PR #2; negative control closed without merge.
- [x] Live synthetic intake and secure configuration checks (HTTP 200; DynamoDB row and KMS-encrypted versioned attachment verified).
- [x] Signed, version-specific evidence with active GOVERNANCE Object Lock verified.
- [x] OSCAL validation and version-specific evidence retrieval.
- [ ] Submit the final reviewed commit SHA; agree on assessor access, evidence retention and cleanup timing.

## 5. End-to-end deployment and chain of custody

The first post-merge deployment run did not pass because restricted AWS read permissions caused Terraform to misidentify existing buckets as missing. The workflow stopped before unsafe changes could be applied. Direct authorized checks confirmed the uploads, log and evidence buckets existed. The fix added limited bucket-configuration read access, including S3 ListBucket and GetAccelerateConfiguration, to the already scoped plan and deployment-read policies; it did not grant general object-content access or resource creation rights. [PR #4](https://github.com/CybersecurityMom/cgep-app-starter/pull/4) passed with only the intended API log-retention update planned, and merged. 

[Main run 52388440160, attempt 1](https://github.com/CybersecurityMom/cgep-app-starter/actions/runs/52388440160) passed all five stages: Plan, Policy check, Apply, Sign and Upload. The approved deployment was an in-place API audit log update, not a second full infrastructure deployment. The signing job created a keyless Cosign signature using GitHub OIDC, a SHA-256 digest and a version-specific receipt. The upload job placed the archive, hash, signature bundle and receipt in the dedicated KMS-encrypted S3 evidence vault under a run/attempt prefix. All four versions had active 30-day GOVERNANCE retention.

Independent verification retrieved the exact four S3 object versions, matched the receipt downloaded from GitHub, verified SHA-256 and the main-workflow signing identity, inspected the signed plan, tests, apply summary and prior live checks, and checked each retention record. The terminal reported **CHAIN INTACT**. The [deployment evidence folder](evidence/capstone/ci/deployment/) preserves the receipt, sanitized pipeline outputs and verification records.

## 6. OSCAL and control traceability

The course [framework mapping primer](FRAMEWORKS.md) recommends NIST SP 800-66 Rev. 2 guidance for HIPAA. Because the primer notes that HIPAA has no official NIST OSCAL catalog, this project uses a clearly identified educational local OSCAL catalog of five selected HIPAA requirements, with NIST guidance cited in metadata and exact regulatory section identifiers recorded as properties. The profile imports that catalog, and the component's source points to the same catalog.

The [component definition](oscal/components/patient-intake.json) connects encryption/decryption, backup support, transmission security, access control and audit controls to the five Rego policy files, verified Terraform addresses, hash and version-specific signed evidence URIs. Every requirement is marked partial; evidence supports the implemented portion only. Trestle 5.2.2 validated the authored catalog, profile, component and resolved catalog using OSCAL 1.2.1. The link check confirmed the selected control IDs, catalog source, receipt versions and hash match the independently verified run. Local workspace-only Trestle import URIs are not shipped in the authored profile.

## 7. Next sprint and residual risks

- Test a backup restoration and document recovery objectives; versioning is not a full disaster-recovery program.
- Assess key-policy separation, least privilege, workforce and patient authentication, endpoint policies, incident response, data-event coverage and delivery/monitoring effectiveness.
- Evaluate resilience, reserved concurrency, tracing, abuse controls and review the need for WAF with an appropriate budget and compatible architecture. No claim is made that a deferred feature was implemented.
- Add independent security assessment and production governance, including organizational risk analysis, workforce safeguards, data handling, applicable contracts and audit review. No real patient information was used.
- Preserve the private signed vault and usable KMS key through the agreed assessment/retention period, review available free-plan credits, and coordinate teardown afterward; do not bypass Object Lock or delete the encryption key prematurely. The capstone workload, bootstrap and evidence vault have not been reported destroyed. The introductory starter deployment was destroyed.

## References

- [CGE-P capstone brief](https://github.com/GRCEngClub/cgep-labs/blob/main/guides/07_01_capstone_brief.md)
- [NIST SP 800-66 Rev. 2](https://doi.org/10.6028/NIST.SP.800-66r2)
- [45 CFR Part 164, Subpart C](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C)
- [AWS VPC gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)
- [AWS KMS pricing](https://aws.amazon.com/kms/pricing/)
