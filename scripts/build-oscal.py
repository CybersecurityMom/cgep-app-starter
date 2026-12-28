#!/usr/bin/env python3
"""Build a HIPAA-oriented OSCAL component from independently verified capstone evidence."""
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence/capstone/ci/deployment"
OSCAL = ROOT / "oscal"
NS = "https://github.com/CybersecurityMom/cgep-app-starter"
NIST = "https://doi.org/10.6028/NIST.SP.800-66r2"
SOURCE = "../catalogs/hipaa-security-rule.json"
RUN = "52388440160"
WORKFLOW = "CybersecurityMom/cgep-app-starter/.github/workflows/grc-gate.yml@refs/heads/main"

# Local educational selection, not an official NIST-issued HIPAA OSCAL catalog.
# Each selected section has a traceable policy and real Terraform addresses.
CONTROLS = [
    ("hipaa-164-312-a-2-iv", "164.312(a)(2)(iv)", "Encryption and decryption",
     "Protect stored electronic health information through an appropriate encryption mechanism.",
     "Uploads and evidence use SSE-KMS; DynamoDB uses the same rotating customer-managed KMS key. Live checks verified encryption configuration and a synthetic encrypted attachment. Key management procedures and organization-wide encryption coverage remain outside this assessment.",
     ["s3_kms.rego", "dynamodb_kms.rego"],
     ["aws_kms_key.capstone", "aws_s3_bucket_server_side_encryption_configuration.uploads",
      "aws_s3_bucket_server_side_encryption_configuration.evidence", "aws_dynamodb_table.intake"]),
    ("hipaa-164-308-a-7-ii-a", "164.308(a)(7)(ii)(A)", "Data backup plan",
     "Establish procedures for maintaining retrievable copies of electronic health information.",
     "Uploads and evidence buckets have versioning; the dedicated evidence vault has 30-day GOVERNANCE Object Lock. These support recovery and evidence preservation, but do not establish a complete backup program, tested restore, or disaster recovery plan.",
     ["storage_recovery.rego"],
     ["aws_s3_bucket_versioning.uploads", "aws_s3_bucket_versioning.evidence",
      "aws_s3_bucket_object_lock_configuration.evidence"]),
    ("hipaa-164-312-e-1", "164.312(e)(1)", "Transmission security",
     "Apply safeguards to protect electronic health information transmitted over networks.",
     "Uploads and evidence bucket policies deny non-TLS requests. Lambda uses the existing private subnets and HTTPS-only egress to S3 and DynamoDB gateway endpoints. Private networking supports transmission protection; this is not a comprehensive transport or integrity assessment.",
     ["private_lambda.rego"],
     ["aws_s3_bucket_policy.uploads", "aws_s3_bucket_policy.evidence", "aws_lambda_function.intake",
      "aws_subnet.private[0]", "aws_subnet.private[1]", "aws_security_group.lambda",
      "aws_vpc_endpoint.s3", "aws_vpc_endpoint.dynamodb"]),
    ("hipaa-164-312-a-1", "164.312(a)(1)", "Access control",
     "Limit access to electronic health information to authorized entities.",
     "The intake route requires IAM authorization, the Lambda role is constrained to the designated data operations, and uploads/evidence buckets block public access. A synthetic IAM-signed request succeeded. Workforce access management, patient identity, periodic access review and other access controls remain outside scope.",
     ["api_audit.rego"],
     ["aws_apigatewayv2_route.intake", "aws_iam_role_policy.lambda_inline",
      "aws_s3_bucket_public_access_block.uploads", "aws_s3_bucket_public_access_block.evidence"]),
    ("hipaa-164-312-b", "164.312(b)", "Audit controls",
     "Provide mechanisms to record and examine activity in systems handling electronic health information.",
     "API access logs capture request metadata, not patient payloads; CloudTrail is multi-region with log-file validation and management events. The verified main-branch deployment updated API log retention and produced signed, versioned evidence. This is not a complete activity review or proof of all data-event coverage.",
     ["api_audit.rego"],
     ["aws_apigatewayv2_stage.default", "aws_cloudwatch_log_group.api",
      "aws_cloudtrail.management", "aws_s3_bucket.evidence",
      "aws_s3_bucket_object_lock_configuration.evidence"]),
]

def read(path):
    return json.loads(path.read_text())

def write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")

def prop(name, value):
    return {"name": name, "ns": NS, "value": value}

def uid():
    return str(uuid4())

def ids(catalog):
    result = []
    for control in catalog.get("controls", []):
        result.append(control["id"])
        result += ids(control)
    for group in catalog.get("groups", []):
        result += ids(group)
    return result

def verify_links():
    receipt = read(EVIDENCE / "receipt.json")
    rv = (EVIDENCE / "receipt-version.txt").read_text().strip()
    assert receipt["run_id"] == RUN and receipt["run_attempt"] == "1"
    assert receipt["workflow_ref"] == WORKFLOW
    assert re.fullmatch(r"[0-9a-f]{40}", receipt["commit"])
    assert re.fullmatch(r"[0-9a-f]{64}", receipt["sha256"])
    assert receipt["bundle_key"] == f"runs/{RUN}/attempt-1/evidence-{RUN}-1-{receipt['commit']}.tar.gz"
    assert re.fullmatch(r"acme-health-intake-evidence-[0-9a-f]{8}", receipt["vault"])
    for version in [rv, receipt["version_id"], receipt["hash_version_id"], receipt["signature_version_id"]]:
        assert version and version not in ("None", "null") and not any(c.isspace() for c in version)
    assert (EVIDENCE / "chain-verification.txt").read_text().strip().endswith("CHAIN INTACT")
    return receipt, rv

def main():
    receipt, rv = verify_links()
    expected = {c[0] for c in CONTROLS}
    catalog_path = OSCAL / "catalogs/hipaa-security-rule.json"
    profile_path = OSCAL / "profiles/cge-p-minimum.json"
    component_path = OSCAL / "components/patient-intake.json"
    if len(sys.argv) == 2 and sys.argv[1] == "--check-resolved":
        resolved_path = OSCAL / "catalogs/cge-p-minimum-resolved.json"
        assert set(ids(read(resolved_path)["catalog"])) == expected
        cat = read(catalog_path)["catalog"]
        profile = read(profile_path)["profile"]
        impl = read(component_path)["component-definition"]["components"][0]["control-implementations"][0]
        assert (component_path.parent / impl["source"]).resolve() == catalog_path.resolve()
        assert (profile_path.parent / profile["imports"][0]["href"]).resolve() == catalog_path.resolve()
        assert set(ids(cat)) == expected
        assert {i for s in profile["imports"][0]["include-controls"] for i in s["with-ids"]} == expected
        assert {r["control-id"] for r in impl["implemented-requirements"]} == expected
        for req in impl["implemented-requirements"]:
            links = {l["rel"]: urlsplit(l["href"]) for l in req["links"]}
            for rel, key, version in [
                ("evidence", receipt["bundle_key"], receipt["version_id"]),
                ("evidence-receipt", f"runs/{RUN}/attempt-1/receipt.json", rv),
            ]:
                link = links[rel]
                assert link.scheme == "s3" and link.netloc == receipt["vault"]
                assert unquote(link.path.lstrip("/")) == key
                assert parse_qs(link.query) == {"versionId": [version]}
            props = {p["name"]: p["value"] for p in req["props"]}
            assert props["evidence-sha256"] == receipt["sha256"]
            assert props["evidence-object-version"] == receipt["version_id"]
        print("PASS: Resolved catalog, profile, component and exact verified evidence links agree.")
        return

    assert len(sys.argv) == 1, "Use build-oscal.py [--check-resolved]"
    plan = read(EVIDENCE / "plan-summary.json")
    resources = {r["address"] for r in plan}
    assert len(resources) == 46, "Expected the verified 46-resource capstone baseline"
    for _, section, _, _, _, policies, addresses in CONTROLS:
        assert set(addresses) <= resources, f"Unknown resource for {section}"
        for policy in policies:
            p = ROOT / "policies" / policy
            assert section in p.read_text(), f"Missing policy mapping: {policy}"
    now = datetime.now(timezone.utc).isoformat()
    def metadata(title):
        return {"title": title, "last-modified": now, "version": "1.0.0", "oscal-version": "1.2.1",
                "props": [prop("primary-framework", "HIPAA Security Rule"),
                          prop("guidance-source", "NIST SP 800-66 Rev. 2")],
                "links": [{"rel": "reference", "href": NIST,
                           "text": "NIST SP 800-66 Rev. 2 implementation guidance (not an OSCAL catalog)"}]}
    def uri(key, version):
        return f"s3://{receipt['vault']}/{quote(key, safe='/')}?versionId={quote(version, safe='')}"
    evidence_links = [
        {"rel": "evidence", "href": uri(receipt["bundle_key"], receipt["version_id"]),
         "text": "Verified signed main-branch CI bundle: plan, policy tests, apply summary and prior live verification."},
        {"rel": "evidence-receipt", "href": uri(f"runs/{RUN}/attempt-1/receipt.json", rv),
         "text": "Exact S3 receipt version used to independently verify the signature, hash and retention."},
    ]
    controls, requirements = [], []
    for cid, section, title, objective, narrative, policies, addresses in CONTROLS:
        controls.append({"id": cid, "title": title, "props": [prop("hipaa-section", section)],
                         "parts": [{"id": cid + "_smt", "name": "statement", "prose": objective}]})
        requirements.append({"uuid": uid(), "control-id": cid, "description": narrative,
            "props": [{"name": "implementation-status", "value": "partial"},
                      prop("hipaa-section", section),
                      *[prop("rego-policy", "policies/" + p) for p in policies],
                      *[prop("terraform-resource", a) for a in addresses],
                      prop("evidence-object-version", receipt["version_id"]),
                      prop("evidence-sha256", receipt["sha256"])],
            "links": evidence_links})
    catalog = {"catalog": {"uuid": uid(),
        "metadata": metadata("HIPAA Security Rule — local educational selection based on NIST SP 800-66 Rev. 2"),
        "controls": controls}}
    profile = {"profile": {"uuid": uid(), "metadata": metadata("Acme Health — selected HIPAA controls"),
        "imports": [{"href": SOURCE, "include-controls": [{"with-ids": [c[0] for c in CONTROLS]}]}],
        "merge": {"as-is": True}}}
    component = {"component-definition": {"uuid": uid(),
        "metadata": metadata("Acme Health — Patient Intake API HIPAA control implementation"),
        "components": [{"uuid": uid(), "type": "software", "title": "Governed Patient Intake API",
            "description": "Terraform-governed AWS Lambda, API Gateway, DynamoDB, S3, VPC, CloudTrail and evidence pipeline. Synthetic lab data only.",
            "purpose": "Demonstrate selected HIPAA safeguards with tested policies and independently verified signed evidence; not a legal compliance determination.",
            "control-implementations": [{"uuid": uid(), "source": SOURCE,
                "description": "Local HIPAA control selection with NIST SP 800-66 Rev. 2 guidance and exact observed evidence. All implementations are partial.",
                "implemented-requirements": requirements}]}]}}
    write(catalog_path, catalog)
    write(profile_path, profile)
    write(component_path, component)
    print("PASS: Five HIPAA control narratives, real Terraform addresses and all five policy mappings.")
    print("PASS: OSCAL catalog, profile and component generated from the independently verified receipt.")

if __name__ == "__main__":
    main()
