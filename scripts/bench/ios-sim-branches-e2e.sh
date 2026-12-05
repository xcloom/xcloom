#!/usr/bin/env bash
# End-to-end 3-branch iOS Simulator cold-relaunch switch benchmark on real apple/sample-food-truck.
#
# Boots ONE existing Shutdown iPhone simulator only through the machine's boot queue
# (XCLOOM_SIM_BOOT_CMD or sim-boot on PATH, see scripts/lib/sim-lease.sh),
# builds & installs real apple/sample-food-truck (pinned commit 3954a769e99f),
# compiles libXCLoomBranchRuntime.dylib (platform 7) + 3 distinct branch-tagged iphonesimulator
# patch dylibs, switches branch-alpha -> branch-beta -> branch-gamma -> branch-alpha via
# `xcloom branches switch-sim --json`, proves live dlopen/dlsym + post-main UIApplication active
# RunLoop readiness + non-blank screenshots + full container (Documents, Library/Application Support,
# NSUserDefaults) APFS CoW isolation, preserves raw JSONL + screenshots to --out-dir, and cleanly
# shuts down ONLY the simulator booted by this script on exit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/lib/sim-lease.sh
source "$REPO_ROOT/scripts/lib/sim-lease.sh"

FOOD_TRUCK_REPO="https://github.com/apple/sample-food-truck"
FOOD_TRUCK_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
OUT_DIR="${XCLOOM_BENCH_OUT:-${TMPDIR:-/tmp}/xcloom-ios-sim-branches-e2e-out}"
FOOD_TRUCK_APP=""
EXPLICIT_UDID=""
KEEP_TMP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir)
      [ $# -ge 2 ] || { echo "ios-sim-branches-e2e: --out-dir requires a path" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --udid)
      [ $# -ge 2 ] || { echo "ios-sim-branches-e2e: --udid requires a simulator UUID" >&2; exit 2; }
      EXPLICIT_UDID="$2"
      shift 2
      ;;
    --food-truck-app)
      [ $# -ge 2 ] || { echo "ios-sim-branches-e2e: --food-truck-app requires a path" >&2; exit 2; }
      FOOD_TRUCK_APP="$2"
      shift 2
      ;;
    --keep-tmp)
      KEEP_TMP=1
      shift
      ;;
    -h|--help)
      sed -n '2,13p' "$0"
      exit 0
      ;;
    *)
      echo "ios-sim-branches-e2e: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

[ "$(uname -s)" = "Darwin" ] || { echo "ERROR: ios-sim-branches-e2e requires macOS" >&2; exit 1; }
sim_boot_queue_resolve || exit 1

mkdir -p "$OUT_DIR"
TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-branches-e2e.XXXXXX")"
# Place the tiny APFS CoW branch store on the same APFS volume as CoreSimulator (~/.cache)
# so clonefile(2) operates in true CoW mode (no EXDEV cross-volume fallback).
mkdir -p "${HOME}/.cache/xcloom"
STORE_DIR="$(mktemp -d "${HOME}/.cache/xcloom/branches-e2e-store.XXXXXX")"
UDID=""
BOOTED_BY_US=0
INSTALLED_BUNDLE_ID=""

cleanup() {
  local rc=$?
  if [ "$BOOTED_BY_US" -eq 1 ] && [ -n "$UDID" ]; then
    if [ -n "$INSTALLED_BUNDLE_ID" ]; then
      xcrun simctl terminate "$UDID" "$INSTALLED_BUNDLE_ID" >/dev/null 2>&1 || true
      xcrun simctl uninstall "$UDID" "$INSTALLED_BUNDLE_ID" >/dev/null 2>&1 || true
    fi
    xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true
  fi
  if [ "$KEEP_TMP" -ne 1 ]; then
    if [ -n "${TMPDIR_WORK:-}" ] && [ -d "$TMPDIR_WORK" ]; then
      rm -rf "$TMPDIR_WORK"
    fi
    if [ -n "${STORE_DIR:-}" ] && [ -d "$STORE_DIR" ]; then
      rm -rf "$STORE_DIR"
    fi
  fi
  return "$rc"
}
trap cleanup EXIT

# 1. Resolve or build xcloom CLI binary (respecting CARGO_TARGET_DIR).
if [ -n "${XCLOOM_BIN:-}" ] && [ -x "${XCLOOM_BIN}" ]; then
  BIN="$XCLOOM_BIN"
else
  TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
  if [ -x "$TARGET_DIR/release/xcloom" ]; then
    BIN="$TARGET_DIR/release/xcloom"
  elif [ -x "$TARGET_DIR/debug/xcloom" ]; then
    BIN="$TARGET_DIR/debug/xcloom"
  else
    echo "== Building xcloom CLI (CARGO_TARGET_DIR=$TARGET_DIR)..."
    (cd "$REPO_ROOT" && CARGO_TARGET_DIR="$TARGET_DIR" cargo build -p xcloom-cli)
    BIN="$TARGET_DIR/debug/xcloom"
  fi
fi
[ -x "$BIN" ] || { echo "ERROR: xcloom binary not found at $BIN" >&2; exit 1; }

echo "== xcloom: $BIN"
echo "== evidence out-dir: $OUT_DIR"

# 2. Build real apple/sample-food-truck (pinned commit 3954a769e99f) for iphonesimulator.
if [ -n "$FOOD_TRUCK_APP" ]; then
  [ -d "$FOOD_TRUCK_APP" ] || { echo "ERROR: --food-truck-app not found: $FOOD_TRUCK_APP" >&2; exit 1; }
  APP_BUNDLE="$FOOD_TRUCK_APP"
else
  FT_DIR="$TMPDIR_WORK/sample-food-truck"
  echo "== Cloning apple/sample-food-truck @ ${FOOD_TRUCK_COMMIT}..."
  mkdir -p "$FT_DIR"
  git -C "$FT_DIR" init -q
  git -C "$FT_DIR" remote add origin "$FOOD_TRUCK_REPO"
  git -C "$FT_DIR" fetch -q --depth 1 origin "$FOOD_TRUCK_COMMIT"
  git -C "$FT_DIR" checkout -q FETCH_HEAD

  DD_DIR="$TMPDIR_WORK/DerivedData"
  echo "== Building real Food Truck.xcodeproj (iphonesimulator Debug)..."
  xcodebuild \
    -project "$FT_DIR/Food Truck.xcodeproj" \
    -scheme "Food Truck" \
    -sdk iphonesimulator \
    -destination "generic/platform=iOS Simulator" \
    -configuration Debug \
    -derivedDataPath "$DD_DIR" \
    CODE_SIGN_IDENTITY="-" \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGNING_ALLOWED=YES \
    build >"$OUT_DIR/xcodebuild.log" 2>&1 || {
      echo "ERROR: xcodebuild Food Truck failed; tail of $OUT_DIR/xcodebuild.log:" >&2
      tail -n 40 "$OUT_DIR/xcodebuild.log" >&2
      exit 1
    }

  APP_BUNDLE="$(find "$DD_DIR/Build/Products/Debug-iphonesimulator" -maxdepth 2 -name "Food Truck.app" -type d | head -n 1)"
  [ -n "$APP_BUNDLE" ] && [ -d "$APP_BUNDLE" ] || {
    echo "ERROR: built Food Truck.app not found under $DD_DIR/Build/Products/Debug-iphonesimulator" >&2
    exit 1
  }
fi

BUNDLE_ID="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$APP_BUNDLE/Info.plist")"
[ -n "$BUNDLE_ID" ] || { echo "ERROR: could not read CFBundleIdentifier from $APP_BUNDLE/Info.plist" >&2; exit 1; }
echo "== Built app: $APP_BUNDLE (bundle_id=$BUNDLE_ID)"

# 3. Compile iphonesimulator libXCLoomBranchRuntime.dylib + 3 distinct branch-bound patch dylibs.
RUNTIME_DYLIB="$TMPDIR_WORK/libXCLoomBranchRuntime.dylib"
"$BIN" branches build-runtime --platform ios-simulator --out "$RUNTIME_DYLIB" --json >"$OUT_DIR/build-runtime.json"

HOST_ARCH="$(uname -m)"
if [ "$HOST_ARCH" = "arm64" ]; then
  SIM_ARCH="arm64"
else
  SIM_ARCH="x86_64"
fi
SIM_SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
SIM_TARGET="${SIM_ARCH}-apple-ios17.0-simulator"

build_patch_dylib() {
  local branch="$1"
  local marker="$2"
  local out_dylib="$3"
  local c_file="$TMPDIR_WORK/patch_${branch}.c"
  cat >"$c_file" <<EOF
__attribute__((visibility("default"), used))
const char xcloom_patch_branch_tag[] = "XCLOOM_PATCH_BRANCH_ID=${branch}";
__attribute__((visibility("default"), used))
const char *xcloom_branch_id(void) {
    return "${branch}";
}
__attribute__((visibility("default"), used))
const char *xcloom_branch_marker(void) {
    return "${marker}";
}
EOF
  xcrun --sdk iphonesimulator clang \
    -dynamiclib \
    -target "$SIM_TARGET" \
    -isysroot "$SIM_SDK" \
    -std=c11 -O2 -Wall -Wextra \
    -install_name "@rpath/$(basename "$out_dylib")" \
    -o "$out_dylib" "$c_file"
  codesign --force --sign - "$out_dylib" >/dev/null 2>&1
  otool -l "$out_dylib" | grep -q "platform 7" || {
    echo "ERROR: $out_dylib is not LC_BUILD_VERSION platform 7" >&2
    exit 1
  }
  local sha
  sha="$(shasum -a 256 "$out_dylib" | awk '{print $1}')"
  printf '{"branch_id":"%s","sha256":"%s","source":"ios-sim-branches-e2e"}\n' "$branch" "$sha" >"${out_dylib}.branch.json"
}

PATCH_ALPHA="$TMPDIR_WORK/libPatchAlpha.dylib"
PATCH_BETA="$TMPDIR_WORK/libPatchBeta.dylib"
PATCH_GAMMA="$TMPDIR_WORK/libPatchGamma.dylib"
build_patch_dylib "branch-alpha" "food-truck-patch:branch-alpha:v1" "$PATCH_ALPHA"
build_patch_dylib "branch-beta"  "food-truck-patch:branch-beta:v2"  "$PATCH_BETA"
build_patch_dylib "branch-gamma" "food-truck-patch:branch-gamma:v3" "$PATCH_GAMMA"
echo "== Compiled & verified 3 platform-7 branch-bound iphonesimulator patch dylibs"

# 4. Select ONE existing Shutdown stock iPhone simulator (or honor --udid) and boot it through the boot queue.
#    If a candidate is concurrently booted by another process ("already booted"), skip it without
#    ever adopting or shutting down another project's simulator.
if [ -n "$EXPLICIT_UDID" ]; then
  CANDIDATE_UDIDS=("$EXPLICIT_UDID")
else
  DEVICES_JSON="$TMPDIR_WORK/sim-devices.json"
  xcrun simctl list devices available -j >"$DEVICES_JSON"
  CANDIDATE_UDIDS=()
  while IFS= read -r cand_udid; do
    [ -n "$cand_udid" ] && CANDIDATE_UDIDS+=("$cand_udid")
  done < <(python3 -c '
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
stock_re = re.compile(r"^iPhone (SE|Air|X|XR|XS|[0-9]+)\b")
cands = []
for rt, devs in data.get("devices", {}).items():
    if "iOS" not in rt:
        continue
    for d in devs:
        if not d.get("isAvailable", False):
            continue
        if d.get("state", "").lower() != "shutdown":
            continue
        name = d.get("name", "")
        if "duo" in name.lower():
            continue
        if not stock_re.match(name):
            continue
        cands.append((rt, d["udid"], name))
cands.sort(key=lambda x: (x[0], x[1]), reverse=True)
for c in cands:
    print(c[1])
' "$DEVICES_JSON")
  [ "${#CANDIDATE_UDIDS[@]}" -gt 0 ] || { echo "ERROR: no available Shutdown iPhone simulator found" >&2; exit 1; }
fi

for CAND in "${CANDIDATE_UDIDS[@]}"; do
  echo "== Booting Shutdown simulator $CAND via ${SIM_BOOT_QUEUE_ARGV[0]}..."
  set +e
  SIM_BOOT_OUT="$(sim_boot_queue_run "$CAND" 2>&1)"
  SIM_BOOT_RC=$?
  set -e
  printf '%s\n' "$SIM_BOOT_OUT"
  if printf '%s\n' "$SIM_BOOT_OUT" | grep -qi "already booted"; then
    if [ -n "$EXPLICIT_UDID" ]; then
      echo "ERROR: explicit simulator $CAND was already booted by another process; refusing to adopt or shut it down" >&2
      exit 1
    fi
    echo "== Candidate $CAND was booted concurrently; skipping to next Shutdown simulator..."
    continue
  fi
  if [ "$SIM_BOOT_RC" -ne 0 ]; then
    echo "ERROR: boot queue failed for $CAND (rc=$SIM_BOOT_RC)" >&2
    exit 1
  fi
  UDID="$CAND"
  BOOTED_BY_US=1
  break
done

[ -n "$UDID" ] && [ "$BOOTED_BY_US" -eq 1 ] || {
  echo "ERROR: could not boot any uncontested Shutdown iPhone simulator via ${SIM_BOOT_QUEUE_ARGV[0]}" >&2
  exit 1
}

UPTIME_START="$(uptime)"
echo "== Host load at benchmark start: $UPTIME_START"

echo "== Installing $BUNDLE_ID onto $UDID..."
xcrun simctl install "$UDID" "$APP_BUNDLE"
INSTALLED_BUNDLE_ID="$BUNDLE_ID"

verify_switch_json() {
  local json_file="$1"
  local exp_branch="$2"
  local exp_symbol="$3"
  local exp_backend="$4"
  local exp_doc_state="$5"
  local exp_app_support="$6"
  local exp_ud_note="$7"
  local min_clonefiles="$8"
  local dest_evidence="$9"
  python3 -c '
import json, shutil, sys
(
    json_file, exp_branch, exp_symbol, exp_backend,
    exp_doc_state, exp_app_support, exp_ud_note, min_clone, dest_ev
) = sys.argv[1:10]
with open(json_file, "r", encoding="utf-8") as fh:
    rep = json.load(fh)
assert rep.get("ok") is True, f"switch failed: {rep}"
assert rep.get("switch_mode") == "simulator_cold_relaunch", f"unexpected switch_mode: {rep}"
assert rep.get("branch_id") == exp_branch, f"branch mismatch: {rep}"
assert int(rep.get("pid", 0)) > 0, f"missing pid: {rep}"

# Verify exact additive 5-phase timing accounting.
phase_sum = (
    int(rep["prepare_sim_ms"])
    + int(rep["save_outgoing_ms"])
    + int(rep["hydrate_incoming_ms"])
    + int(rep["launch_to_first_runloop_ms"])
    + int(rep["verify_ms"])
)
assert phase_sum == int(rep["total_switch_ms"]), (
    f"timing phases sum {phase_sum} != total_switch_ms {rep['\''total_switch_ms'\'']}: {rep}"
)

ev = rep.get("runtime_evidence") or {}
assert ev.get("event") == "branch_runtime_init", f"bad runtime event: {ev}"
assert ev.get("branch_id") == exp_branch, f"evidence branch mismatch: {ev}"
assert ev.get("patch_branch_id") == exp_branch, f"patch_branch_id mismatch: {ev}"
assert ev.get("dlopen_status") == "ok", f"dlopen_status not ok: {ev}"
assert ev.get("symbol_result") == exp_symbol, f"symbol mismatch: expected {exp_symbol}, got {ev}"
assert ev.get("backend_url") == exp_backend, f"backend_url mismatch: expected {exp_backend}, got {ev}"

ready = rep.get("ready_evidence") or {}
assert ready.get("event") == "branch_ready", f"missing post-main branch_ready event: {ready}"
assert ready.get("branch_id") == exp_branch, f"ready branch mismatch: {ready}"
assert ready.get("pid") == rep.get("pid"), f"ready pid mismatch: {ready}"
assert ready.get("ready_source") == "ui_application_did_become_active_runloop", f"unexpected ready_source: {ready}"

def check_opt(actual, expected, label):
    if expected == "__NONE__":
        assert actual is None, f"expected clean {label}=None, got {actual!r} ({ready})"
    else:
        assert actual == expected, f"expected restored {label}={expected!r}, got {actual!r} ({ready})"

check_opt(ready.get("documents_state"), exp_doc_state, "documents_state")
check_opt(ready.get("app_support_state"), exp_app_support, "app_support_state")
check_opt(ready.get("user_defaults_note"), exp_ud_note, "user_defaults_note")
assert int(rep.get("clonefile_files", 0)) >= int(min_clone), f"clonefile_files < {min_clone}: {rep}"
shutil.copyfile(rep["evidence_log"], dest_ev)
' "$json_file" "$exp_branch" "$exp_symbol" "$exp_backend" "$exp_doc_state" "$exp_app_support" "$exp_ud_note" "$min_clonefiles" "$dest_evidence"
}

capture_and_verify_nonblank_screenshot() {
  local png_path="$1"
  local local_shot="$STORE_DIR/shot.png"
  rm -f "$local_shot"
  xcrun simctl io "$UDID" screenshot --type=png "$local_shot" >/dev/null
  mv "$local_shot" "$png_path"
  python3 -c '
import struct, sys, zlib
path = sys.argv[1]
with open(path, "rb") as fh:
    data = fh.read()
assert data[:8] == b"\x89PNG\r\n\x1a\n", f"not a valid PNG: {path}"
pos = 8
width = height = 0
idat = bytearray()
while pos + 8 <= len(data):
    length = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    chunk = data[pos+8:pos+8+length]
    pos += 12 + length
    if ctype == b"IHDR":
        width, height = struct.unpack(">II", chunk[:8])
    elif ctype == b"IDAT":
        idat.extend(chunk)
raw = zlib.decompress(bytes(idat))
# Sample every 4096th byte across the raw scanlines to prove non-uniform (non-blank) UI frame.
sample = set(raw[::4096])
assert width >= 300 and height >= 500, f"unexpected screenshot dimensions {width}x{height}"
assert len(sample) >= 8, f"screenshot {path} looks blank/single-color (distinct sampled byte values={len(sample)})"
' "$png_path"
}

write_branch_app_state() {
  local doc_val="$1"
  local db_val="$2"
  local ud_val="$3"
  mkdir -p "$DATA_CONTAINER/Documents" "$DATA_CONTAINER/Library/Application Support" "$DATA_CONTAINER/Library/Preferences"
  printf '%s\n' "$doc_val" >"$DATA_CONTAINER/Documents/branch-state.txt"
  printf '%s\n' "$db_val" >"$DATA_CONTAINER/Library/Application Support/branch-data.db"
  # Write UserDefaults through the simulator's live cfprefsd daemon (never behind its back on disk).
  xcrun simctl spawn "$UDID" defaults write "$DATA_CONTAINER/Library/Preferences/${BUNDLE_ID}.plist" XCLoomBranchNote -string "$ud_val"
}

DATA_CONTAINER="$(xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" data)"
[ -d "$DATA_CONTAINER" ] || { echo "ERROR: missing app data container for $BUNDLE_ID" >&2; exit 1; }

# Switch 1: baseline -> branch-alpha
echo "== [1/4] Switching -> branch-alpha..."
"$BIN" branches switch-sim \
  --udid "$UDID" \
  --bundle-id "$BUNDLE_ID" \
  --branch branch-alpha \
  --store "$STORE_DIR" \
  --runtime-dylib "$RUNTIME_DYLIB" \
  --patch-dylib "$PATCH_ALPHA" \
  --backend-url "https://alpha.food-truck.preview.local" \
  --preserve-state \
  --json >"$OUT_DIR/switch-1-alpha.json"
verify_switch_json \
  "$OUT_DIR/switch-1-alpha.json" \
  "branch-alpha" \
  "food-truck-patch:branch-alpha:v1" \
  "https://alpha.food-truck.preview.local" \
  "__NONE__" \
  "__NONE__" \
  "__NONE__" \
  "0" \
  "$OUT_DIR/evidence-1-alpha.jsonl"
capture_and_verify_nonblank_screenshot "$OUT_DIR/screenshot-1-alpha.png"
write_branch_app_state "branch-alpha-order-state-101" "alpha-app-support-db-101" "alpha-defaults-note-101"

# Switch 2: branch-alpha -> branch-beta
echo "== [2/4] Switching branch-alpha -> branch-beta..."
"$BIN" branches switch-sim \
  --udid "$UDID" \
  --bundle-id "$BUNDLE_ID" \
  --branch branch-beta \
  --store "$STORE_DIR" \
  --runtime-dylib "$RUNTIME_DYLIB" \
  --patch-dylib "$PATCH_BETA" \
  --backend-url "https://beta.food-truck.preview.local" \
  --preserve-state \
  --json >"$OUT_DIR/switch-2-beta.json"
verify_switch_json \
  "$OUT_DIR/switch-2-beta.json" \
  "branch-beta" \
  "food-truck-patch:branch-beta:v2" \
  "https://beta.food-truck.preview.local" \
  "__NONE__" \
  "__NONE__" \
  "__NONE__" \
  "0" \
  "$OUT_DIR/evidence-2-beta.jsonl"
capture_and_verify_nonblank_screenshot "$OUT_DIR/screenshot-2-beta.png"
[ ! -e "$DATA_CONTAINER/Documents/branch-state.txt" ] || {
  echo "ERROR: branch-alpha Documents/branch-state.txt leaked into branch-beta!" >&2
  exit 1
}
[ ! -e "$DATA_CONTAINER/Library/Application Support/branch-data.db" ] || {
  echo "ERROR: branch-alpha Library/Application Support/branch-data.db leaked into branch-beta!" >&2
  exit 1
}
write_branch_app_state "branch-beta-order-state-202" "beta-app-support-db-202" "beta-defaults-note-202"

# Switch 3: branch-beta -> branch-gamma
echo "== [3/4] Switching branch-beta -> branch-gamma..."
"$BIN" branches switch-sim \
  --udid "$UDID" \
  --bundle-id "$BUNDLE_ID" \
  --branch branch-gamma \
  --store "$STORE_DIR" \
  --runtime-dylib "$RUNTIME_DYLIB" \
  --patch-dylib "$PATCH_GAMMA" \
  --backend-url "https://gamma.food-truck.preview.local" \
  --preserve-state \
  --json >"$OUT_DIR/switch-3-gamma.json"
verify_switch_json \
  "$OUT_DIR/switch-3-gamma.json" \
  "branch-gamma" \
  "food-truck-patch:branch-gamma:v3" \
  "https://gamma.food-truck.preview.local" \
  "__NONE__" \
  "__NONE__" \
  "__NONE__" \
  "0" \
  "$OUT_DIR/evidence-3-gamma.jsonl"
capture_and_verify_nonblank_screenshot "$OUT_DIR/screenshot-3-gamma.png"
[ ! -e "$DATA_CONTAINER/Library/Application Support/branch-data.db" ] || {
  echo "ERROR: branch-beta Library/Application Support/branch-data.db leaked into branch-gamma!" >&2
  exit 1
}
write_branch_app_state "branch-gamma-order-state-303" "gamma-app-support-db-303" "gamma-defaults-note-303"

# Switch 4: branch-gamma -> branch-alpha (must restore Documents, Application Support, and NSUserDefaults!)
echo "== [4/4] Switching branch-gamma -> branch-alpha (verifying full-container APFS CoW + NSUserDefaults restore)..."
"$BIN" branches switch-sim \
  --udid "$UDID" \
  --bundle-id "$BUNDLE_ID" \
  --branch branch-alpha \
  --store "$STORE_DIR" \
  --runtime-dylib "$RUNTIME_DYLIB" \
  --patch-dylib "$PATCH_ALPHA" \
  --backend-url "https://alpha.food-truck.preview.local" \
  --preserve-state \
  --json >"$OUT_DIR/switch-4-alpha-restore.json"
verify_switch_json \
  "$OUT_DIR/switch-4-alpha-restore.json" \
  "branch-alpha" \
  "food-truck-patch:branch-alpha:v1" \
  "https://alpha.food-truck.preview.local" \
  "branch-alpha-order-state-101" \
  "alpha-app-support-db-101" \
  "alpha-defaults-note-101" \
  "1" \
  "$OUT_DIR/evidence-4-alpha-restore.jsonl"
capture_and_verify_nonblank_screenshot "$OUT_DIR/screenshot-4-alpha-restore.png"

RESTORED_DOC="$(tr -d '\r\n' <"$DATA_CONTAINER/Documents/branch-state.txt")"
RESTORED_DB="$(tr -d '\r\n' <"$DATA_CONTAINER/Library/Application Support/branch-data.db")"
[ "$RESTORED_DOC" = "branch-alpha-order-state-101" ] || {
  echo "ERROR: expected restored Documents/branch-state.txt='branch-alpha-order-state-101', got '$RESTORED_DOC'" >&2
  exit 1
}
[ "$RESTORED_DB" = "alpha-app-support-db-101" ] || {
  echo "ERROR: expected restored Application Support/branch-data.db='alpha-app-support-db-101', got '$RESTORED_DB'" >&2
  exit 1
}

# Verify clean-store --dry-run inspects the populated store without deleting anything.
"$BIN" branches clean-store --store "$STORE_DIR" --dry-run --json >"$OUT_DIR/clean-store-dry-run.json"
UPTIME_END="$(uptime)"
echo "== Host load at benchmark end: $UPTIME_END"

# 5. Summarize exact additive wall-clock latencies (cold-relaunch to first active RunLoop) and save summary.json.
python3 -c '
import json, statistics, sys
out_dir, udid, bundle_id, commit, uptime_start, uptime_end = sys.argv[1:7]
steps = [
    ("1", "baseline->branch-alpha", f"{out_dir}/switch-1-alpha.json"),
    ("2", "branch-alpha->branch-beta", f"{out_dir}/switch-2-beta.json"),
    ("3", "branch-beta->branch-gamma", f"{out_dir}/switch-3-gamma.json"),
    ("4", "branch-gamma->branch-alpha", f"{out_dir}/switch-4-alpha-restore.json"),
]
rows = []
print("")
print("== Measured Real Food-Truck Cold-Relaunch 3-Branch Switch Latencies (to UIApplication active RunLoop) ==")
print(f"{'\''step'\'':<4} {'\''transition'\'':<27} {'\''pid'\'':<7} {'\''prep_ms'\'':>7} {'\''save_ms'\'':>7} {'\''hydr_ms'\'':>7} {'\''launch_ms'\'':>9} {'\''ver_ms'\'':>6} {'\''total_ms'\'':>8} {'\''cow'\'':>4}  symbol")
for idx, label, path in steps:
    with open(path, "r", encoding="utf-8") as fh:
        r = json.load(fh)
    ev = r["runtime_evidence"]
    rd = r["ready_evidence"]
    row = {
        "step": int(idx),
        "transition": label,
        "branch_id": r["branch_id"],
        "pid": r["pid"],
        "prepare_sim_ms": r["prepare_sim_ms"],
        "save_outgoing_ms": r["save_outgoing_ms"],
        "hydrate_incoming_ms": r["hydrate_incoming_ms"],
        "launch_to_first_runloop_ms": r["launch_to_first_runloop_ms"],
        "verify_ms": r["verify_ms"],
        "total_switch_ms": r["total_switch_ms"],
        "clonefile_files": r["clonefile_files"],
        "symbol_result": ev.get("symbol_result"),
        "backend_url": ev.get("backend_url"),
        "readiness_event": rd.get("ready_source"),
        "documents_state": rd.get("documents_state"),
        "app_support_state": rd.get("app_support_state"),
        "user_defaults_note": rd.get("user_defaults_note"),
    }
    rows.append(row)
    print(
        f"{idx:<4} {label:<27} {row['\''pid'\'']:<7} "
        f"{row['\''prepare_sim_ms'\'']:>7} {row['\''save_outgoing_ms'\'']:>7} "
        f"{row['\''hydrate_incoming_ms'\'']:>7} {row['\''launch_to_first_runloop_ms'\'']:>9} "
        f"{row['\''verify_ms'\'']:>6} {row['\''total_switch_ms'\'']:>8} "
        f"{row['\''clonefile_files'\'']:>4}  {row['\''symbol_result'\'']}"
    )

med_prep = statistics.median(r["prepare_sim_ms"] for r in rows)
med_save = statistics.median(r["save_outgoing_ms"] for r in rows)
med_hydr = statistics.median(r["hydrate_incoming_ms"] for r in rows)
med_launch = statistics.median(r["launch_to_first_runloop_ms"] for r in rows)
med_ver = statistics.median(r["verify_ms"] for r in rows)
med_total = statistics.median(r["total_switch_ms"] for r in rows)

print(
    f"\nMEDIAN (n={len(rows)}): prepare_sim_ms={med_prep} save_outgoing_ms={med_save} "
    f"hydrate_incoming_ms={med_hydr} launch_to_first_runloop_ms={med_launch} "
    f"verify_ms={med_ver} total_switch_ms={med_total}"
)
print(f"HOST UPTIME: start={uptime_start} | end={uptime_end}")
print(
    f"FULL-CONTAINER RESTORE PROOF: documents={rows[-1]['\''documents_state'\'']!r}, "
    f"app_support={rows[-1]['\''app_support_state'\'']!r}, "
    f"user_defaults={rows[-1]['\''user_defaults_note'\'']!r} (4/4 non-blank screenshots verified)"
)
print(f"RAW EVIDENCE + SCREENSHOTS SAVED: {out_dir}")

summary = {
    "ok": True,
    "switch_mode": "simulator_cold_relaunch",
    "timing_model": "cold_relaunch_to_first_active_runloop",
    "app": "apple/sample-food-truck",
    "commit": commit,
    "bundle_id": bundle_id,
    "udid": udid,
    "host_uptime_start": uptime_start,
    "host_uptime_end": uptime_end,
    "switches": rows,
    "median_ms": {
        "prepare_sim_ms": med_prep,
        "save_outgoing_ms": med_save,
        "hydrate_incoming_ms": med_hydr,
        "launch_to_first_runloop_ms": med_launch,
        "verify_ms": med_ver,
        "total_switch_ms": med_total,
    },
    "evidence_dir": out_dir,
}
with open(f"{out_dir}/summary.json", "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
' "$OUT_DIR" "$UDID" "$BUNDLE_ID" "$FOOD_TRUCK_COMMIT" "$UPTIME_START" "$UPTIME_END"
