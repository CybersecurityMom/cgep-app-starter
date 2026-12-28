#!/usr/bin/env bash
# Evaluate a saved Terraform plan without applying it. Never commit the raw plan.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PLAN=${1:-hardened.tfplan}
EVIDENCE=${2:-"$ROOT/evidence/capstone"}
mkdir -p "$EVIDENCE"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
umask 077

for tool in terraform opa conftest python3; do
    command -v "$tool" >/dev/null || { echo "FAIL: Missing $tool"; exit 2; }
done

# Run the fixture tests before trusting the plan gate.
opa test -v "$ROOT/policies" | tee "$EVIDENCE/opa-tests.txt"
terraform -chdir="$ROOT/terraform" show -json "$PLAN" > "$WORK/plan.json"

# Preserve only addresses and actions, not potentially sensitive values.
python3 - "$WORK/plan.json" "$EVIDENCE/plan-summary.json" <<'PY'
import json, sys
from pathlib import Path
p = json.loads(Path(sys.argv[1]).read_text())
if p.get("errored") or p.get("complete") is False:
    raise SystemExit("FAIL: Incomplete or errored Terraform plan")
res = [{"address": r["address"], "actions": r["change"]["actions"]}
       for r in p.get("resource_changes", []) if r.get("mode") == "managed"]
if not p.get("planned_values", {}).get("root_module", {}).get("resources"):
    raise SystemExit("FAIL: No planned root resources")
Path(sys.argv[2]).write_text(json.dumps(res, indent=2) + "\n")
print(f"PASS: Plan summary saved ({len(res)} managed resource entries).")
PY

set +e
conftest test --policy "$ROOT/policies" --namespace main --output json "$WORK/plan.json" > "$EVIDENCE/conftest-results.json"
status=$?
set -e
cat "$EVIDENCE/conftest-results.json"
if [[ "$status" -ne 0 ]]; then
    echo "FAIL: Capstone policy gate (exit $status)"
    exit "$status"
fi
echo "PASS: Capstone policy gate"
