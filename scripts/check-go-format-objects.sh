#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go build -o "$tmp/plan9asmscan" ./cmd/plan9asmscan
goroot=$(go env GOROOT)
for goarch in 386 amd64 arm arm64 wasm; do
  goos=linux
  if [[ "$goarch" == wasm ]]; then
    goos=js
  fi
  "$tmp/plan9asmscan" -corpus go-formats -goroot "$goroot" \
    -goos "$goos" -goarch "$goarch" -verify-obj -format json \
    -out "$tmp/$goarch.json"
done

python3 - "$tmp" <<'PY'
import json
import sys
from pathlib import Path

# These are Go 1.27 floors for concrete formats accepted by cmd/asm,
# independent of how many extra combinations the generator attempts, together
# with upper bounds on context-dependent and unsupported forms so regressions
# cannot silently shift compiled forms into context or unsupported buckets.
limits = {
    "386":   {"min_forms": 9900,  "max_context": 58,  "max_unsupported": 133},
    "amd64": {"min_forms": 14800, "max_context": 71,  "max_unsupported": 164},
    "arm":   {"min_forms": 400,   "max_context": 94,  "max_unsupported": 0},
    "arm64": {"min_forms": 1400,  "max_context": 111, "max_unsupported": 26},
    "wasm":  {"min_forms": 450,   "max_context": 19,  "max_unsupported": 0},
}
for arch, spec in limits.items():
    report = json.loads((Path(sys.argv[1]) / (arch + ".json")).read_text(encoding="utf-8"))
    expected = report["ir_generated_forms"]
    compiled = report.get("object_compiled_forms", 0)
    errors = [form for form in report["forms"] if form.get("object_error")]
    print(f"{arch}: accepted_forms={report['unique_forms']} ir={expected} obj={compiled} "
          f"inputs={report.get('object_probe_inputs', 0)} context={report['context_forms']} "
          f"unsupported={report['unsupported_forms']}")
    if report["unique_forms"] < spec["min_forms"]:
        sys.exit(f"{arch}: expected at least {spec['min_forms']} native Go formats")
    if report["context_forms"] > spec["max_context"]:
        sys.exit(f"{arch}: context_forms={report['context_forms']} exceeds ceiling {spec['max_context']}")
    if report["unsupported_forms"] > spec["max_unsupported"]:
        sys.exit(f"{arch}: unsupported_forms={report['unsupported_forms']} exceeds ceiling {spec['max_unsupported']}")
    if report["parse_err_count"] or not report.get("object_compiled_verified"):
        sys.exit(f"{arch}: parse errors or missing object verification")
    if report.get("object_probe_inputs", 0) < expected or not expected or compiled != expected or errors:
        for row in errors[:10]:
            print(f"{row['form']}: {row['object_error']}", file=sys.stderr)
        sys.exit(f"{arch}: {compiled}/{expected} forms compiled")
PY
