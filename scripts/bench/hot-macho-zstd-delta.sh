#!/usr/bin/env bash
# Measure what a one-line Swift edit costs to ship as a new main Mach-O, for apple/sample-food-truck
# built by the direct engine for the iOS Simulator (Debug).
#
# Builds the app, copies its main executable, rebuilds with no change (control), appends one line
# to a Swift file, rebuilds, and runs scripts/bench/macho_delta.py on (before, control) and
# (before, after): whole-file zstd, zstd with the old file as a long-window prefix (--patch-from),
# and FastCDC / fixed 512 KiB chunk dedup. Measurement only; no product path uses these encodings.
#
# Usage:
#   bash scripts/bench/hot-macho-zstd-delta.sh [options]
#
# Options:
#   --root DIR          temporary root (default: /tmp/xcloom-bench-macho-delta)
#   --project DIR       existing local git clone of apple/sample-food-truck (optional)
#   --oss-repo URL      git URL to clone when --project is omitted
#   --oss-commit SHA    pinned commit (default: 3954a769e99f3cc53297d94f2b960ceb2665b3d6)
#   --scheme NAME       Xcode scheme (default: Food Truck)
#   --edit-file PATH    Swift file to edit, relative to the clone (default: App/Orders/OrderRow.swift)
#   --xcloom BIN        xcloom binary (default: ${CARGO_TARGET_DIR:-target}/release/xcloom)
#   --level N           zstd level (default: 19)
#   --export-dir DIR    write results.json, summary.txt and machine.txt there
#   --cleanup           delete --root on exit
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="/tmp/xcloom-bench-macho-delta"
PROJECT_DIR=""
OSS_REPO="https://github.com/apple/sample-food-truck"
OSS_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
SCHEME="Food Truck"
EDIT_FILE="App/Orders/OrderRow.swift"
XCLOOM_BIN="${CARGO_TARGET_DIR:-target}/release/xcloom"
LEVEL=19
EXPORT_DIR=""
CLEANUP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --project) PROJECT_DIR="$2"; shift 2 ;;
    --oss-repo) OSS_REPO="$2"; shift 2 ;;
    --oss-commit) OSS_COMMIT="$2"; shift 2 ;;
    --scheme) SCHEME="$2"; shift 2 ;;
    --edit-file) EDIT_FILE="$2"; shift 2 ;;
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --level) LEVEL="$2"; shift 2 ;;
    --export-dir) EXPORT_DIR="$2"; shift 2 ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$ROOT" in
  /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*) ;;
  *) echo "refusing --root outside a temporary directory: $ROOT" >&2; exit 2 ;;
esac
[ -x "$XCLOOM_BIN" ] || { echo "missing executable xcloom binary: $XCLOOM_BIN" >&2; exit 1; }
XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd -P)/$(basename "$XCLOOM_BIN")"
ZSTD="$(command -v zstd || true)"
[ -n "$ZSTD" ] || { echo "zstd not found on PATH (brew install zstd)" >&2; exit 1; }

mkdir -p "$ROOT"
ROOT="$(cd "$ROOT" && pwd -P)"
if [ "$CLEANUP" = 1 ]; then
  trap 'rm -rf "$ROOT"' EXIT
fi
FIXTURE="$ROOT/fixture"
STATE="$ROOT/state"
log() { printf '[macho-delta %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

run_git() {
  mkdir -p "$ROOT/git-home"
  env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$ROOT/git-home" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
}

rm -rf "$FIXTURE" "$STATE"
if [ -n "$PROJECT_DIR" ]; then
  [ -d "$PROJECT_DIR/.git" ] || { echo "--project is not a git repo: $PROJECT_DIR" >&2; exit 2; }
  log "cloning local repo $PROJECT_DIR @ $OSS_COMMIT"
  run_git clone --quiet --no-hardlinks "$PROJECT_DIR" "$FIXTURE"
else
  log "cloning $OSS_REPO @ $OSS_COMMIT"
  run_git clone --quiet "$OSS_REPO" "$FIXTURE"
fi
run_git -C "$FIXTURE" checkout --quiet "$OSS_COMMIT"
mkdir -p "$STATE/home" "$STATE/tmp"

build() {
  local label="$1"
  env -i HOME="$STATE/home" TMPDIR="$STATE/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
    XCLOOM_LOCAL_CACHE_DIR="$STATE/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 \
    "$XCLOOM_BIN" build --local --engine direct \
    --repo "$FIXTURE" --scheme "$SCHEME" --platform ios-simulator --json \
    >"$ROOT/build-$label.json" 2>"$ROOT/build-$label.stderr" \
    || { tail -n 30 "$ROOT/build-$label.stderr" >&2; exit 1; }
  /usr/bin/python3 -I - "$ROOT/build-$label.json" "$ROOT/main-$label" <<'PY'
import json, plistlib, shutil, sys
from pathlib import Path
res, dst = sys.argv[1:3]
data = json.load(open(res, encoding="utf-8"))
if data.get("engine") != "direct":
    raise SystemExit(f"expected engine=direct, got {data.get('engine')!r}")
app = Path(data["app_path"])
exe = plistlib.load(open(app / "Info.plist", "rb"))["CFBundleExecutable"]
shutil.copyfile(app / exe, dst)
print(f"{app / exe}")
PY
}

log "build 1 (before edit)"
build before >/dev/null
log "build 2 (no change, control)"
build control >/dev/null
printf '\npublic let xcloomMachoDeltaMarker: String = "edited"\n' >>"$FIXTURE/$EDIT_FILE"
log "build 3 (after one-line edit to $EDIT_FILE)"
build after >/dev/null

for pair in control after; do
  /usr/bin/python3 -I "$HERE/macho_delta.py" --zstd "$ZSTD" --level "$LEVEL" \
    "$ROOT/main-before" "$ROOT/main-$pair" >"$ROOT/results-$pair.json"
done
/usr/bin/python3 -I - "$ROOT/results-control.json" "$ROOT/results-after.json" "$ROOT/results.json" <<'PY'
import json, sys
control, after, out = sys.argv[1:4]
json.dump({"no_change_rebuild": json.load(open(control)), "one_line_edit": json.load(open(after))},
          open(out, "w"), indent=2)
PY

summary() {
  /usr/bin/python3 -I - "$ROOT/results.json" <<'PY'
import json, sys
runs = json.load(open(sys.argv[1], encoding="utf-8"))
for title, r in runs.items():
    n = r["new_bytes"]
    def row(name, v):
        return f"  {name:<22} {v:>12,d} B  {100.0 * v / n:6.2f}% of the new file"
    print(f"{title}: main Mach-O before {r['old_bytes']:,d} B, after {n:,d} B, "
          f"identical={r['identical']}, zstd -{r['zstd_level']}")
    print(row("raw", n))
    print(row("whole_zstd", r["whole_zstd"]))
    print(row("patch_from_zstd", r["patch_from_zstd"]))
    print(row("fastcdc_new_bytes", r["fastcdc_new_bytes"]))
    print(row("fastcdc_new_zstd", r["fastcdc_new_zstd"]))
    print(row("fixed512k_new_bytes", r["fixed512k_new_bytes"]))
    print(f"  fastcdc chunks: {r['fastcdc_chunks_novel']} of {r['fastcdc_chunks_new']} new; "
          f"512 KiB chunks: {r['fixed512k_chunks_novel']} new")
PY
}
summary | tee "$ROOT/summary.txt"

if [ -n "$EXPORT_DIR" ]; then
  mkdir -p "$EXPORT_DIR"
  cp "$ROOT/results.json" "$ROOT/summary.txt" "$EXPORT_DIR/"
  {
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "fixture: apple/sample-food-truck @ $OSS_COMMIT, scheme '$SCHEME', iOS Simulator Debug, direct engine"
    echo "edit: one appended line in $EDIT_FILE"
    echo "zstd: $("$ZSTD" --version | head -1)"
    echo "macOS: $(sw_vers -productVersion) ($(sw_vers -buildVersion)); $(xcodebuild -version | tr '\n' ' ')"
    echo "chip: $(sysctl -n machdep.cpu.brand_string)"
  } >"$EXPORT_DIR/machine.txt"
  log "exported to $EXPORT_DIR"
fi
