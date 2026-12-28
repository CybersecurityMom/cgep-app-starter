#!/usr/bin/env bash
set -euo pipefail
umask 077

EVIDENCE=${1:?Sanitized evidence directory required}
WORK=${2:?Signing working directory required}
: "${VAULT:?Dedicated capstone evidence vault required}"
: "${KMS_KEY:?Evidence KMS key required}"
: "${GITHUB_RUN_ID:?}"; : "${GITHUB_RUN_ATTEMPT:?}"; : "${GITHUB_SHA:?}"; : "${GITHUB_WORKFLOW_REF:?}"
[[ "$GITHUB_REF" == "refs/heads/main" && "$GITHUB_EVENT_NAME" != "pull_request" ]]
cd "$WORK"

BUNDLE="evidence-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${GITHUB_SHA}.tar.gz"
PREFIX="runs/${GITHUB_RUN_ID}/attempt-${GITHUB_RUN_ATTEMPT}"

put_object() {
  local version
  version=$(aws s3api put-object --bucket "$VAULT" --key "$PREFIX/$1" --body "$1" \
    --server-side-encryption aws:kms --ssekms-key-id "$KMS_KEY" \
    --checksum-algorithm SHA256 --if-none-match '*' --query VersionId --output text)
  [[ -n "$version" && "$version" != None && "$version" != null ]]
  printf '%s\n' "$version"
}

check_retention() {
  aws s3api get-object-retention --bucket "$VAULT" --key "$PREFIX/$1" --version-id "$2" --output json > retention.json
  python3 - <<'PY'
import json
from datetime import datetime, timezone
r = json.load(open("retention.json"))["Retention"]
assert r["Mode"] == "GOVERNANCE"
assert datetime.fromisoformat(r["RetainUntilDate"].replace("Z", "+00:00")) > datetime.now(timezone.utc)
PY
}

BUNDLE_VERSION=$(put_object "$BUNDLE")
HASH_VERSION=$(put_object "$BUNDLE.sha256")
SIGN_VERSION=$(put_object "$BUNDLE.sig.bundle")
check_retention "$BUNDLE" "$BUNDLE_VERSION"
check_retention "$BUNDLE.sha256" "$HASH_VERSION"
check_retention "$BUNDLE.sig.bundle" "$SIGN_VERSION"

python3 - "$VAULT" "$PREFIX" "$BUNDLE" "$BUNDLE_VERSION" "$HASH_VERSION" "$SIGN_VERSION" <<'PY' > receipt.json
import json, os, sys
from pathlib import Path
vault,prefix,bundle,version,hv,sv = sys.argv[1:]
print(json.dumps({
    "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
    "vault": vault, "bundle_key": f"{prefix}/{bundle}", "version_id": version,
    "sha256": Path(bundle + ".sha256").read_text().strip(), "hash_version_id": hv,
    "signature_version_id": sv, "commit": os.environ["GITHUB_SHA"],
    "workflow_ref": os.environ["GITHUB_WORKFLOW_REF"]
}, indent=2))
PY
RECEIPT_VERSION=$(put_object receipt.json)
check_retention receipt.json "$RECEIPT_VERSION"
cp receipt.json "$EVIDENCE/receipt.json"
printf '%s\n' "$RECEIPT_VERSION" > "$EVIDENCE/receipt-version.txt"
printf 'PASS: Four version-specific objects have active governance retention.\n' > "$EVIDENCE/vault-upload-status.txt"
echo "PASS: Signed, hashed, KMS-encrypted evidence uploaded with exact version receipts."
