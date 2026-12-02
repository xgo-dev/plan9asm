#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
build_flags=(-C "$root/cmd/plan9asmll")
if [[ -n ${PLAN9ASMLL_COVERPROFILE:-} ]]; then
  export GOCOVERDIR="$tmp/coverage"
  mkdir -p "$GOCOVERDIR"
  build_flags+=(-cover -coverpkg=.,github.com/xgo-dev/plan9asm/cmd/internal/asmfile)
fi
go build "${build_flags[@]}" -o "$tmp/plan9asmll" .
native_frame=$(paste -sd, "$root/scripts/stdlib-native-frame-functions.txt")
args=(-external "$native_frame" -patterns std -targets linux/386,linux/amd64,linux/arm,linux/arm64,js/wasm -out "$tmp/objects" -repo-root "$root" -strict-load)
CGO_ENABLED=0 "$tmp/plan9asmll" "${args[@]}" -list-only >"$tmp/tasks.json"
CGO_ENABLED=0 "$tmp/plan9asmll" "${args[@]}" -compile -keep-obj 2>"$tmp/compiler.log" || {
  cat "$tmp/compiler.log" >&2
  exit 1
}
cat "$tmp/compiler.log" >&2
python3 - "$tmp/tasks.json" "$tmp/compiler.log" <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

with open(sys.argv[1], encoding="utf-8") as manifest:
    targets = json.load(manifest)
# Check each actual import against the assembly members in that target's Go
# archive. A compiler-generated ABI wrapper alone cannot supply the native body.
imports = {}
for line in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines():
    marker = re.fullmatch(r"== target (.+) ==", line)
    if marker:
        target_id = marker[1]
    entry = re.search(r": external function (\S+) \(native definition required\)$", line)
    if entry:
        imports.setdefault(target_id, set()).add(entry[1])
for target_id, symbols in imports.items():
    goos, goarch = target_id.split("-", 1)
    env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    for pkg in {s.rsplit(".", 1)[0] for s in symbols}:
        archive = subprocess.check_output(["go", "list", "-export", "-f", "{{.Export}}", pkg], env=env, text=True).strip()
        listing = subprocess.check_output(["go", "tool", "nm", archive], text=True)
        definitions = {fields[-1] for line in listing.splitlines()
                       if "(_go_.o)" not in line and len(fields := line.split()) >= 3 and fields[-2] == "T"}
        missing = {s for s in symbols if s.rsplit(".", 1)[0] == pkg} - definitions
        if missing:
            sys.exit(f"{target_id}: missing native assembly definitions: {sorted(missing)}")
    print(f"{target_id}: verified {len(symbols)} native assembly definitions")
for target in targets:
    tasks = target["tasks"]
    outputs = {Path(task["out_ll"]).with_suffix(".o") for task in tasks}
    if not tasks or len(outputs) != len(tasks):
        sys.exit(f'{target["target"]}: empty or duplicate assembly outputs')
    for obj in outputs:
        if not obj.is_file() or obj.stat().st_size == 0:
            sys.exit(f"missing or empty object: {obj}")
    def contains_definition(obj):
        for line in obj.with_suffix(".ll").read_text(encoding="utf-8").splitlines():
            if line.startswith("define "):
                return True
            if line.startswith("@") and not re.match(r"^@.*? = (external|extern_weak)\b", line):
                return True
        return False

    with_definitions = sum(contains_definition(obj) for obj in outputs)
    print(f'{target["target"]}: {len(outputs)} nonempty objects, '
          f'{with_definitions} with function/data definitions, {len(outputs) - with_definitions} without')
PY
if [[ -n ${PLAN9ASMLL_COVERPROFILE:-} ]]; then
  go tool covdata textfmt -pkg=github.com/xgo-dev/plan9asm/cmd/internal/asmfile -i="$GOCOVERDIR" -o="$PLAN9ASMLL_COVERPROFILE"
  if ! awk '/\/cmd\/internal\/asmfile\/translate\.go:/ && $NF > 0 { hit=1 } END { exit !hit }' "$PLAN9ASMLL_COVERPROFILE"; then
    echo "missing executed asmfile translation counters in $PLAN9ASMLL_COVERPROFILE" >&2
    exit 1
  fi
fi
