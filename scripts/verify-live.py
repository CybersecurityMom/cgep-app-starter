#!/usr/bin/env python3
"""Live capstone verification. No resource identifiers or credentials are printed."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import uuid
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence" / "capstone"
EVIDENCE.mkdir(parents=True, exist_ok=True)
checks = {}
smoke = None

def call(args, label):
    result = subprocess.run(args, text=True, capture_output=True, cwd=ROOT)
    if result.returncode:
        raise SystemExit(f"FAIL: {label} (exit {result.returncode}); private diagnostic not printed")
    return json.loads(result.stdout)

def aws(service, action, *args):
    return call(["aws", service, action, *args, "--region", "us-east-2",
                 "--output", "json", "--no-cli-pager"], f"{service}:{action}")

def require(name, value):
    checks[name] = bool(value)
    print(("PASS: " if value else "FAIL: ") + name, flush=True)
    if not value:
        raise SystemExit(1)

def out(name):
    return outputs[name]["value"]

def bucket_controls(name, bucket, key):
    e = aws("s3api", "get-bucket-encryption", "--bucket", bucket)
    rule = e["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    require(name + " customer-managed encryption",
            rule["SSEAlgorithm"] == "aws:kms" and rule.get("KMSMasterKeyID") == key)
    p = aws("s3api", "get-public-access-block", "--bucket", bucket)["PublicAccessBlockConfiguration"]
    require(name + " public access blocked", all(p.get(k) is True for k in
            ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]))
    v = aws("s3api", "get-bucket-versioning", "--bucket", bucket)
    require(name + " versioning", v.get("Status") == "Enabled")
    policy = json.loads(aws("s3api", "get-bucket-policy", "--bucket", bucket)["Policy"])
    require(name + " TLS enforcement", any(
        s.get("Effect") == "Deny" and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") in ("false", ["false"], False)
        and "s3:*" in ([s["Action"]] if isinstance(s.get("Action"), str) else s.get("Action", []))
        for s in policy["Statement"]))

try:
    outputs = call(["terraform", "-chdir=terraform", "output", "-json"], "read Terraform outputs")
    for name in ("api_url", "intake_table", "lambda_function_name", "private_subnet_ids",
                 "uploads_bucket", "vpc_id", "kms_key_arn", "evidence_vault_name", "trail_bucket", "trail_name"):
        require("Output available: " + name, name in outputs and bool(outputs[name]["value"]))
    state = call(["terraform", "-chdir=terraform", "show", "-json"], "read remote state")
    managed = [x for x in state.get("values", {}).get("root_module", {}).get("resources", []) if x.get("mode") == "managed"]
    require("All 46 hardened baseline resources tracked", len(managed) == 46)
    key, upload, vault, table = (out(x) for x in ("kms_key_arn", "uploads_bucket", "evidence_vault_name", "intake_table"))
    require("Customer-managed KMS key rotation",
            aws("kms", "get-key-rotation-status", "--key-id", key).get("KeyRotationEnabled") is True)
    bucket_controls("Uploads", upload, key)
    bucket_controls("Evidence vault", vault, key)
    lock = aws("s3api", "get-object-lock-configuration", "--bucket", vault)["ObjectLockConfiguration"]
    retention = lock.get("Rule", {}).get("DefaultRetention", {})
    require("Evidence vault Object Lock: 30-day GOVERNANCE",
            lock.get("ObjectLockEnabled") == "Enabled" and retention.get("Mode") == "GOVERNANCE" and retention.get("Days", 0) >= 30)
    ddb = aws("dynamodb", "describe-table", "--table-name", table)["Table"]
    require("DynamoDB customer-managed encryption",
            ddb.get("SSEDescription", {}).get("KMSMasterKeyArn") == key and ddb.get("SSEDescription", {}).get("Status") == "ENABLED")

    lam = aws("lambda", "get-function-configuration", "--function-name", out("lambda_function_name"))
    vc = lam["VpcConfig"]
    require("Lambda in both intended private subnets",
            vc["VpcId"] == out("vpc_id") and set(vc["SubnetIds"]) == set(out("private_subnet_ids")))
    subnets = aws("ec2", "describe-subnets", "--subnet-ids", *vc["SubnetIds"])["Subnets"]
    require("Private subnet public-IP assignment disabled", all(not s["MapPublicIpOnLaunch"] for s in subnets))
    groups = aws("ec2", "describe-security-groups", "--group-ids", *vc["SecurityGroupIds"])["SecurityGroups"]
    prefix_lists = aws("ec2", "describe-prefix-lists", "--filters",
                       "Name=prefix-list-name,Values=com.amazonaws.us-east-2.s3,com.amazonaws.us-east-2.dynamodb")["PrefixLists"]
    expected = {p["PrefixListId"] for p in prefix_lists}
    require("Private Lambda security group: no ingress and gateway HTTPS egress only",
            len(groups) == 1 and not groups[0]["IpPermissions"] and len(groups[0]["IpPermissionsEgress"]) == 1
            and len(expected) == 2 and all(
                rule.get("IpProtocol") == "tcp" and rule.get("FromPort") == rule.get("ToPort") == 443
                and not rule.get("IpRanges") and not rule.get("Ipv6Ranges") and not rule.get("UserIdGroupPairs")
                and {p["PrefixListId"] for p in rule.get("PrefixListIds", [])} == expected
                for rule in groups[0]["IpPermissionsEgress"]))

    # Check exact application-level data permissions. The managed VPC
    # execution attachment supplies separate network/logging permissions.
    role = lam["Role"].split("/")[-1]
    pol = aws("iam", "get-role-policy", "--role-name", role, "--policy-name", "intake-data-access")["PolicyDocument"]
    if isinstance(pol, str):
        pol = json.loads(pol)
    statements = pol["Statement"]
    actions = {a for s in statements for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])}
    require("Intake IAM data actions scoped", actions == {"dynamodb:PutItem", "s3:PutObject", "kms:GenerateDataKey", "kms:Decrypt"}
            and all(s["Effect"] == "Allow" for s in statements))
    decrypt = [s for s in statements if "kms:Decrypt" in s["Action"]]
    require("DynamoDB decrypt permission restricted to table and service",
            len(decrypt) == 1 and decrypt[0]["Resource"] == key
            and decrypt[0]["Condition"]["StringEquals"] == {
                "kms:ViaService": "dynamodb.us-east-2.amazonaws.com",
                "kms:EncryptionContext:aws:dynamodb:tableName": table,
                "kms:EncryptionContext:aws:dynamodb:subscriberId": ddb["TableArn"].split(":")[4],
            })

    trail = aws("cloudtrail", "get-trail", "--name", out("trail_name"))["Trail"]
    status = aws("cloudtrail", "get-trail-status", "--name", out("trail_name"))
    selectors = aws("cloudtrail", "get-event-selectors", "--trail-name", out("trail_name"))
    require("Multi-region CloudTrail with log-file validation",
            trail.get("IsMultiRegionTrail") and trail.get("LogFileValidationEnabled") and
            trail.get("S3BucketName") == out("trail_bucket") and status.get("IsLogging"))
    require("CloudTrail management events enabled", any(s.get("IncludeManagementEvents") and s.get("ReadWriteType") == "All"
                                                        for s in selectors.get("EventSelectors", [])))

    endpoint = out("api_url")
    api_id = urlparse(endpoint).hostname.split(".")[0]
    routes = aws("apigatewayv2", "get-routes", "--api-id", api_id)["Items"]
    stage = aws("apigatewayv2", "get-stage", "--api-id", api_id, "--stage-name", "$default")
    require("API IAM authorization", any(r.get("RouteKey") == "POST /intake" and r.get("AuthorizationType") == "AWS_IAM" for r in routes))
    throttling = stage.get("DefaultRouteSettings", {})
    require("API metadata access logs and throttling", bool(stage.get("AccessLogSettings", {}).get("DestinationArn"))
            and 0 < throttling.get("ThrottlingRateLimit", 0) <= 2 and 0 < throttling.get("ThrottlingBurstLimit", 0) <= 5)

    # Exercise both the DynamoDB and S3 paths using an entirely synthetic item.
    # Credentials are supplied to curl via stdin, not command-line arguments.
    if not all(os.environ.get(k) for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")):
        raise SystemExit("FAIL: Temporary AWS credentials must be exported before the signed smoke test")
    auth = (
        'aws-sigv4 = "aws:amz:us-east-2:execute-api"\n'
        'user = "' + os.environ["AWS_ACCESS_KEY_ID"] + ":" + os.environ["AWS_SECRET_ACCESS_KEY"] + '"\n'
        'header = "x-amz-security-token: ' + os.environ["AWS_SESSION_TOKEN"] + '"\n'
    )
    payload = json.dumps({"patient_id": "SYNTHETIC-CAPSTONE-001", "fields": {"reason": "capstone-live-test"}, "attachment_b64": "c3ludGhldGlj"})
    response = subprocess.run(["curl", "--config", "-", "--fail-with-body", "--silent", "--show-error",
                               "--max-time", "30", "--write-out", "\n%{http_code}", "-H", "Content-Type: application/json", "--data-binary", payload, endpoint],
                              input=auth, text=True, capture_output=True)
    body, _, http_status = response.stdout.rpartition("\n")
    print("Synthetic API HTTP status:", http_status if http_status.isdigit() else "unknown", flush=True)
    if response.returncode:
        print("curl exit code:", response.returncode, flush=True)
        # Do not print the response body, endpoint or signed headers. Categorize
        # only known error strings, including any recent Lambda runtime errors.
        detail = (body + " " + response.stderr).lower()
        for needle, label in [
            ("signature", "Signature or SigV4 authentication issue"),
            ("credential", "Credential issue"),
            ("accessdenied", "AWS authorization denied"),
            ("not authorized", "AWS authorization denied"),
            ("forbidden", "API authorization rejected"),
            ("internal server error", "API integration failure"),
            ("timed out", "Request timed out"),
            ("not supported", "Local curl feature unsupported"),
            ("unknown option", "Local curl flag unsupported"),
        ]:
            if needle in detail:
                print("Diagnostic:", label, flush=True)

        # Inspect only error categories from recent Lambda logs; never print
        # raw messages or account-specific identifiers.
        try:
            events = aws("logs", "filter-log-events", "--log-group-name",
                         "/aws/lambda/" + out("lambda_function_name"),
                         "--start-time", str(int((datetime.datetime.now(datetime.timezone.utc).timestamp() - 300) * 1000)),
                         "--limit", "100")["events"]
            messages = " ".join(e.get("message", "").lower() for e in events)
            for needle, label in [
                ("accessdenied", "Lambda data-access denial"),
                ("kms", "KMS-related Lambda error"),
                ("timed out", "Lambda execution timeout"),
                ("endpointconnectionerror", "Lambda service endpoint connectivity error"),
                ("connect timeout", "Lambda downstream connection timeout"),
                ("[error]", "Lambda runtime error"),
            ]:
                if needle in messages:
                    print("Diagnostic:", label, flush=True)
        except (SystemExit, KeyError):
            print("Diagnostic: Lambda runtime log check unavailable", flush=True)
    require("IAM-signed synthetic intake request", response.returncode == 0 and http_status == "200")
    smoke = json.loads(body)
    submission_id = str(uuid.UUID(smoke["submission_id"]))
    require("Intake returned received status", smoke.get("status") == "received")
    item = aws("dynamodb", "get-item", "--table-name", table, "--consistent-read", "--key",
               json.dumps({"submission_id": {"S": submission_id}}))
    require("Synthetic submission persisted", item.get("Item", {}).get("patient_id", {}).get("S") == "SYNTHETIC-CAPSTONE-001")
    obj = aws("s3api", "head-object", "--bucket", upload, "--key", f"uploads/{submission_id}.bin")
    require("Synthetic attachment stored with KMS encryption and versioning",
            obj.get("ServerSideEncryption") == "aws:kms" and obj.get("SSEKMSKeyId") == key and bool(obj.get("VersionId")))
    (EVIDENCE / "hardened-smoke-test.json").write_text(json.dumps({"status": "received", "synthetic": True}, indent=2) + "\n")
    print("PASS: Hardened intake and live safeguards verified", flush=True)
finally:
    (EVIDENCE / "live-verification.json").write_text(json.dumps({
        "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "checks": checks,
        "complete": bool(checks) and checks.get("Synthetic attachment stored with KMS encryption and versioning", False)
    }, indent=2) + "\n")
