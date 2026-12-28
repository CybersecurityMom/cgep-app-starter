#!/usr/bin/env bash
# Verify a capstone run against its independently downloaded GitHub receipt.
set -euo pipefail
umask 077
EVIDENCE_DIR=$(cd "${1:?Evidence artifact directory required}" && pwd)
VAULT=${2:?Expected vault required}
RUN=${3:?Expected run ID required}
ATTEMPT=${4:?Expected run attempt required}
COMMIT=${5:?Expected GitHub commit SHA required}
MODE=${6:-}
[[ -z "$MODE" || "$MODE" == "--tamper" ]]
[[ "$RUN" =~ ^[0-9]+$ && "$ATTEMPT" =~ ^[0-9]+$ && "$COMMIT" =~ ^[0-9a-f]{40}$ ]]
[[ "$VAULT" =~ ^acme-health-intake-evidence-[0-9a-f]{8}$ ]]
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
for tool in aws cosign python3; do command -v "$tool" >/dev/null; done

PREFIX="runs/$RUN/attempt-$ATTEMPT"
BUNDLE="evidence-$RUN-$ATTEMPT-$COMMIT.tar.gz"
WORKFLOW="CybersecurityMom/cgep-app-starter/.github/workflows/grc-gate.yml@refs/heads/main"

python3 - "$EVIDENCE_DIR/receipt.json" "$VAULT" "$PREFIX/$BUNDLE" "$RUN" "$ATTEMPT" "$COMMIT" "$WORKFLOW" <<'PY'
import json, re, sys
f,v,k,run,attempt,commit,w=sys.argv[1:]
r=json.load(open(f))
for field,expected in {"vault":v,"bundle_key":k,"run_id":run,"run_attempt":attempt,"commit":commit,"workflow_ref":w}.items():
    assert r[field]==expected, "Receipt identity mismatch: "+field
assert re.fullmatch(r"[0-9a-f]{64}",r["sha256"])
for field in ("version_id","hash_version_id","signature_version_id"):
    assert isinstance(r[field],str) and r[field] and r[field] not in ("None","null")
print("PASS: Receipt matches expected run, commit, workflow and vault.")
PY
receipt_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$EVIDENCE_DIR/receipt.json" "$1"
}
RECEIPT_VERSION=$(cat "$EVIDENCE_DIR/receipt-version.txt")
[[ -n "$RECEIPT_VERSION" && "$RECEIPT_VERSION" != None && "$RECEIPT_VERSION" != null ]]
BUNDLE_VERSION=$(receipt_field version_id)
HASH_VERSION=$(receipt_field hash_version_id)
SIGN_VERSION=$(receipt_field signature_version_id)
get_version() {
  aws s3api get-object --bucket "$VAULT" --region us-east-2 \
    --key "$PREFIX/$1" --version-id "$2" "$WORK/$1" >/dev/null
}
get_version receipt.json "$RECEIPT_VERSION"
cmp "$EVIDENCE_DIR/receipt.json" "$WORK/receipt.json"
get_version "$BUNDLE" "$BUNDLE_VERSION"
get_version "$BUNDLE.sha256" "$HASH_VERSION"
get_version "$BUNDLE.sig.bundle" "$SIGN_VERSION"
echo "PASS: Exact stored receipt and evidence versions retrieved."

if [[ "$MODE" == "--tamper" ]]; then
  printf 'tamper-test\n' >> "$WORK/$BUNDLE"
fi
python3 - "$WORK/$BUNDLE" "$WORK/$BUNDLE.sha256" "$(receipt_field sha256)" <<'PY'
import hashlib,sys
from pathlib import Path
data,hashfile,expected=sys.argv[1:]
actual=hashlib.sha256(Path(data).read_bytes()).hexdigest()
if actual!=expected or Path(hashfile).read_text().strip()!=expected:
    raise SystemExit("FAIL: SHA-256 mismatch")
print("PASS: SHA-256 integrity verified.")
PY

cosign verify-blob --bundle "$WORK/$BUNDLE.sig.bundle" \
  --certificate-identity "https://github.com/$WORKFLOW" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "$WORK/$BUNDLE"
echo "PASS: Keyless signature and main workflow identity verified."

python3 - "$WORK/$BUNDLE" "$RUN" "$ATTEMPT" "$COMMIT" "$WORKFLOW" <<'PY'
import json, re, sys, tarfile
path,run,attempt,commit,workflow=sys.argv[1:]
expected={"metadata.json","plan-summary.json","conftest-results.json","opa-tests.txt","apply-summary.txt","prior-live-verification.json"}
with tarfile.open(path,"r:gz") as tar:
    files={}
    for m in tar.getmembers():
        if m.isdir() and m.name in (".","./"): continue
        name=m.name.removeprefix("./")
        assert name in expected and m.isfile() and name not in files, "Unexpected archive member"
        assert m.size <= 10_000_000, "Unexpected archive member size"
        files[name]=tar.extractfile(m).read()
    assert set(files)==expected
m=json.loads(files["metadata.json"])
for field,wanted in {"run_id":run,"run_attempt":attempt,"commit":commit,"workflow_ref":workflow,"repository":"CybersecurityMom/cgep-app-starter","ref":"refs/heads/main"}.items():
    assert m[field]==wanted, "Signed metadata mismatch: "+field
assert m["event_name"] in ("push","workflow_dispatch")
changes={r["address"]:r["actions"] for r in json.loads(files["plan-summary.json"]) if r["actions"]!=["no-op"]}
assert changes in ({},{"aws_cloudwatch_log_group.api":["update"]}), "Unexpected signed plan changes"
conftest=json.loads(files["conftest-results.json"])
assert conftest and any(x.get("successes",0)>0 for x in conftest)
assert all(not x.get("failures") and not x.get("exceptions") for x in conftest)
assert b"PASS: 18/18" in files["opa-tests.txt"]
assert re.search(rb"Apply complete! Resources: 0 added, [01] changed, 0 destroyed\.",files["apply-summary.txt"])
assert json.loads(files["prior-live-verification.json"])["complete"] is True
print("PASS: Signed plan, policy checks, apply and prior live verification verified.")
PY

check_retention() {
  aws s3api get-object-retention --bucket "$VAULT" --region us-east-2 \
    --key "$PREFIX/$1" --version-id "$2" --output json |
  python3 -c 'import json,sys; from datetime import datetime,timezone; r=json.load(sys.stdin)["Retention"]; assert r["Mode"]=="GOVERNANCE"; assert datetime.fromisoformat(r["RetainUntilDate"].replace("Z","+00:00")) > datetime.now(timezone.utc)'
}
check_retention "$BUNDLE" "$BUNDLE_VERSION"
check_retention "$BUNDLE.sha256" "$HASH_VERSION"
check_retention "$BUNDLE.sig.bundle" "$SIGN_VERSION"
check_retention receipt.json "$RECEIPT_VERSION"
echo "PASS: All four exact object versions have active GOVERNANCE retention."
echo "CHAIN INTACT"
