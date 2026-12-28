#!/usr/bin/env bash
set -euo pipefail
umask 077

EVIDENCE=${1:?Sanitized evidence directory required}
WORK=${2:?Signing working directory required}
: "${GITHUB_RUN_ID:?}"; : "${GITHUB_RUN_ATTEMPT:?}"; : "${GITHUB_SHA:?}"; : "${GITHUB_WORKFLOW_REF:?}"
[[ "$GITHUB_REF" == "refs/heads/main" && "$GITHUB_EVENT_NAME" != "pull_request" ]]
mkdir -p "$WORK/payload"

# Deliberately allowlist only nonsecret evidence, never state or raw plans.
for f in plan-summary.json conftest-results.json opa-tests.txt apply-summary.txt; do
  test -s "$EVIDENCE/$f"
  cp "$EVIDENCE/$f" "$WORK/payload/"
done
test -s evidence/capstone/live-verification.json
cp evidence/capstone/live-verification.json "$WORK/payload/prior-live-verification.json"
python3 - "$WORK/payload/metadata.json" <<'PY'
import datetime, json, os, sys
from pathlib import Path
metadata = {k.lower().removeprefix("github_"): os.environ[k] for k in
            ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "GITHUB_WORKFLOW_REF",
             "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_EVENT_NAME")}
metadata["commit"] = metadata.pop("sha")
metadata["captured_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
Path(sys.argv[1]).write_text(json.dumps(metadata, indent=2) + "\n")
PY

cd "$WORK"
BUNDLE="evidence-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${GITHUB_SHA}.tar.gz"
tar -czf "$BUNDLE" -C payload .
sha256sum "$BUNDLE" | awk '{print $1}' > "$BUNDLE.sha256"
cosign sign-blob --yes --bundle "$BUNDLE.sig.bundle" "$BUNDLE"
echo "PASS: Keyless capstone evidence signed."
