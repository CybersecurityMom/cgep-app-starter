#!/usr/bin/env bash
# Validate the committed model content in a temporary Trestle workspace.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TRESTLE=${1:-trestle}
command -v "$TRESTLE" >/dev/null
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
"$TRESTLE" version
"$TRESTLE" init
mkdir -p catalogs/hipaa-security-rule catalogs/cge-p-minimum-resolved \
  profiles/cge-p-minimum component-definitions/patient-intake
cp "$ROOT/oscal/catalogs/hipaa-security-rule.json" catalogs/hipaa-security-rule/catalog.json
cp "$ROOT/oscal/catalogs/cge-p-minimum-resolved.json" catalogs/cge-p-minimum-resolved/catalog.json
cp "$ROOT/oscal/profiles/cge-p-minimum.json" profiles/cge-p-minimum/profile.json
cp "$ROOT/oscal/components/patient-intake.json" component-definitions/patient-intake/component-definition.json
"$TRESTLE" validate -f catalogs/hipaa-security-rule/catalog.json
"$TRESTLE" validate -f profiles/cge-p-minimum/profile.json
"$TRESTLE" validate -f component-definitions/patient-intake/component-definition.json
"$TRESTLE" validate -f catalogs/cge-p-minimum-resolved/catalog.json
# Only the temporary authoring workspace uses Trestle-specific URIs.
"$TRESTLE" href -n cge-p-minimum -hr trestle://catalogs/hipaa-security-rule/catalog.json
"$TRESTLE" author profile-resolve -n cge-p-minimum -o cge-p-minimum-recheck
"$TRESTLE" validate -f catalogs/cge-p-minimum-recheck/catalog.json
python3 - <<'PY'
import json
from pathlib import Path
def ids(node):
    result = []
    for c in node.get("controls", []):
        result.append(c["id"])
        result.extend(ids(c))
    for g in node.get("groups", []):
        result.extend(ids(g))
    return result
def load(name):
    return sorted(ids(json.loads(Path(f"catalogs/{name}/catalog.json").read_text())["catalog"]))
assert load("cge-p-minimum-recheck") == load("cge-p-minimum-resolved")
print("PASS: Re-resolved profile control IDs match the delivered resolved catalog.")
PY
cd "$ROOT"
python3 scripts/build-oscal.py --check-resolved
