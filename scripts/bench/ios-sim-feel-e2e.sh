#!/usr/bin/env bash
# End-to-end verification of `xcloom feel build-probe --platform ios-simulator`
# and `xcloom sim launch-instrumented` against Apple's real SwiftUI sample app
# (`apple-food-truck`, pinned in tests/corpus/corpus.json) inside a booted iOS Simulator.
#
# Usage:
#   bash scripts/bench/ios-sim-feel-e2e.sh [--udid <UUID>] [--out-dir <DIR>]
#
# Shared-machine safety:
# - Uses scripts/lib/sim-lease.sh (3-tier portable boot resolver: XCLOOM_SIM_BOOT_BIN -> PATH
#   sim-boot -> xcrun simctl boot + stderr notice; exclusive per-UDID flock; pre-boot + post-boot
#   kqueue parent-death watchdog; exact devicetypes native iPhone selection)
# - Accepts explicit --udid <UUID> (must be Shutdown; refuses implicit "booted") or auto-selects
#   an uncontested Shutdown native iPhone candidate, never adopting or shutting down another
#   process's simulator
# - Uninstalls the test app and releases ONLY the simulator leased by this script on EXIT
# - Preserves raw JSONL probe evidence and inspect-report JSON in --out-dir (default /tmp/xcloom-ios-sim-feel-e2e-out)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/lib/sim-lease.sh
source "$REPO_ROOT/scripts/lib/sim-lease.sh"

XCLOOM_BIN="${XCLOOM_BIN:-${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/xcloom}"
LAUNCH_TIMEOUT_SECS="${LAUNCH_TIMEOUT_SECS:-8}"
WORK_BASE="${XCLOOM_E2E_WORK_BASE:-${TMPDIR:-/tmp}}"
OUT_DIR="${XCLOOM_E2E_OUT_DIR:-${TMPDIR:-/tmp}/xcloom-ios-sim-feel-e2e-out}"
EXPLICIT_UDID="${XCLOOM_E2E_UDID:-${XCLOOM_SIM_UDID:-}}"

while [ $# -gt 0 ]; do
  case "$1" in
    --udid)
      [ $# -ge 2 ] || { echo "error: --udid requires a simulator UUID argument" >&2; exit 2; }
      EXPLICIT_UDID="$2"
      shift 2
      ;;
    --out-dir)
      [ $# -ge 2 ] || { echo "error: --out-dir requires a directory argument" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,16p' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [ -n "$EXPLICIT_UDID" ]; then
  if printf '%s' "$EXPLICIT_UDID" | grep -qiE '^booted$'; then
    echo "error: --udid must be an explicit simulator UUID, not 'booted'" >&2
    exit 2
  fi
  if ! printf '%s' "$EXPLICIT_UDID" | grep -qE '^[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{27}$'; then
    echo "error: invalid simulator UUID for --udid: '$EXPLICIT_UDID'" >&2
    exit 2
  fi
fi

if [ ! -x "$XCLOOM_BIN" ]; then
  echo "error: xcloom binary not found or not executable at $XCLOOM_BIN" >&2
  echo "hint: build with \`cargo build -p xcloom-cli\` or set XCLOOM_BIN" >&2
  exit 1
fi

mkdir -p "$WORK_BASE" "$OUT_DIR"
WORK_DIR="$(mktemp -d "${WORK_BASE%/}/xcloom-ios-sim-feel-e2e.XXXXXX")"
INSTALLED_BUNDLE_ID=""

cleanup() {
  local rc=$?
  if [ "${SIM_LEASE_OWNED:-0}" = "1" ] && [ -n "${SIM_LEASE_UDID:-}" ] && [ -n "$INSTALLED_BUNDLE_ID" ]; then
    xcrun simctl terminate "$SIM_LEASE_UDID" "$INSTALLED_BUNDLE_ID" >/dev/null 2>&1 || true
    xcrun simctl uninstall "$SIM_LEASE_UDID" "$INSTALLED_BUNDLE_ID" >/dev/null 2>&1 || true
  fi
  sim_lease_release
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

echo "=== [1/5] Compile libXCLoomFeelProbe.dylib for ios-simulator ==="
DYLIB_PATH="$WORK_DIR/libXCLoomFeelProbe.dylib"
BUILD_JSON="$("$XCLOOM_BIN" feel build-probe --out "$DYLIB_PATH" --platform ios-simulator --json)"
echo "$BUILD_JSON"

OTOOL_OUT="$(/usr/bin/otool -l "$DYLIB_PATH")"
if ! printf '%s\n' "$OTOOL_OUT" | grep -qE '^[[:space:]]*platform (7|IOSSIMULATOR)([[:space:]]|$)'; then
  echo "error: otool -l did not report LC_BUILD_VERSION platform 7 (IOSSIMULATOR)" >&2
  exit 1
fi
echo "verified: otool -l LC_BUILD_VERSION platform 7 (IOSSIMULATOR)"

echo "=== [2/5] Build real apple-food-truck.app for iphonesimulator ==="
APP_PATH="${FOOD_TRUCK_APP:-}"
if [ -z "$APP_PATH" ]; then
  IFS=$'\t' read -r FT_REPO FT_COMMIT FT_PROJ FT_SCHEME < <(
    python3 - "$REPO_ROOT/tests/corpus/corpus.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    corpus = json.load(f)
for app in corpus["apps"]:
    if app["id"] == "apple-food-truck":
        print(app["repo"], app["commit"], app["container"]["path"], app["scheme"], sep="\t")
        sys.exit(0)
sys.exit("apple-food-truck entry not found in tests/corpus/corpus.json")
PY
  )

  SRC_DIR="${FOOD_TRUCK_REPO:-$WORK_DIR/sample-food-truck}"
  if [ ! -d "$SRC_DIR" ]; then
    git init -q "$SRC_DIR"
    git -C "$SRC_DIR" remote add origin "$FT_REPO"
    git -C "$SRC_DIR" fetch --depth 1 origin "$FT_COMMIT" >/dev/null 2>&1
    git -C "$SRC_DIR" checkout --detach -q FETCH_HEAD
  fi

  DD_DIR="$WORK_DIR/DerivedData"
  echo "building '$FT_SCHEME' from $FT_PROJ @ ${FT_COMMIT:0:12} ..."
  xcodebuild \
    -project "$SRC_DIR/$FT_PROJ" \
    -scheme "$FT_SCHEME" \
    -sdk iphonesimulator \
    -destination "generic/platform=iOS Simulator" \
    -configuration Debug \
    -derivedDataPath "$DD_DIR" \
    CODE_SIGNING_ALLOWED=NO \
    ONLY_ACTIVE_ARCH=YES \
    build >"$WORK_DIR/xcodebuild.log" 2>&1 || {
      echo "error: xcodebuild failed for apple-food-truck; tail of log:" >&2
      tail -n 60 "$WORK_DIR/xcodebuild.log" >&2
      exit 1
    }

  APP_PATH="$(find "$DD_DIR/Build/Products/Debug-iphonesimulator" -maxdepth 1 -name '*.app' | head -n 1)"
  if [ -z "$APP_PATH" ] || [ ! -d "$APP_PATH" ]; then
    echo "error: built .app bundle not found under $DD_DIR/Build/Products/Debug-iphonesimulator" >&2
    exit 1
  fi
fi

BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP_PATH/Info.plist")"
echo "built app: $APP_PATH (bundle_id=$BUNDLE_ID)"

echo "=== [3/5] Acquire one Shutdown native iPhone simulator via sim-lease.sh ==="
sim_lease_acquire "$EXPLICIT_UDID"
UDID="$SIM_LEASE_UDID"
echo "confirmed fresh leased simulator owned by this script: $UDID (backend=$SIM_LEASE_BOOT_BACKEND)"

xcrun simctl install "$UDID" "$APP_PATH"
INSTALLED_BUNDLE_ID="$BUNDLE_ID"

DATA_CONTAINER="$(xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" data)"
APP_TMP_DIR="$DATA_CONTAINER/tmp"
mkdir -p "$APP_TMP_DIR"
FEEL_LOG="$APP_TMP_DIR/xcloom-feel-e2e.jsonl"
rm -f "$FEEL_LOG" "${FEEL_LOG}".tmp.*

echo "=== [4/5] Launch apple-food-truck via xcloom sim launch-instrumented ==="
LAUNCH_JSON="$("$XCLOOM_BIN" sim launch-instrumented \
  --udid "$UDID" \
  --bundle-id "$BUNDLE_ID" \
  --dylib "$DYLIB_PATH" \
  --env "XCLOOM_FEEL_LOG=$FEEL_LOG" \
  --env "XCLOOM_HITCH_BUDGET_MS=16.67" \
  --timeout-secs "$LAUNCH_TIMEOUT_SECS" \
  --terminate-existing \
  --json)"
echo "$LAUNCH_JSON"

if [ ! -s "$FEEL_LOG" ]; then
  echo "error: FeelProbe did not write non-empty JSONL log at $FEEL_LOG" >&2
  exit 1
fi

# Verify no stale .tmp.<pid> staging file was left behind after launch-instrumented cleanup.
STALE_TMP_COUNT="$(find "$APP_TMP_DIR" -maxdepth 1 -name 'xcloom-feel-e2e.jsonl.tmp.*' | wc -l | tr -d ' ')"
if [ "$STALE_TMP_COUNT" != "0" ]; then
  echo "error: found $STALE_TMP_COUNT stale .tmp.<pid> file(s) beside $FEEL_LOG" >&2
  exit 1
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
SAVED_JSONL="$OUT_DIR/apple-food-truck-feel-$STAMP.jsonl"
SAVED_LAUNCH="$OUT_DIR/apple-food-truck-launch-$STAMP.json"
SAVED_INSPECT="$OUT_DIR/apple-food-truck-inspect-$STAMP.json"
cp "$FEEL_LOG" "$SAVED_JSONL"
cp "$FEEL_LOG" "$OUT_DIR/latest-feel.jsonl"
printf '%s\n' "$LAUNCH_JSON" > "$SAVED_LAUNCH"

echo "captured FeelProbe JSONL ($(wc -c < "$SAVED_JSONL" | tr -d ' ') bytes, $(wc -l < "$SAVED_JSONL" | tr -d ' ') lines)"
echo "preserved raw JSONL evidence: $SAVED_JSONL (latest: $OUT_DIR/latest-feel.jsonl)"

set +e
INSPECT_JSON="$("$XCLOOM_BIN" feel inspect-report "$SAVED_JSONL" --sixty-hz --json)"
INSPECT_RC=$?
set -e
printf '%s\n' "$INSPECT_JSON" > "$SAVED_INSPECT"

python3 - "$SAVED_LAUNCH" "$SAVED_INSPECT" "$INSPECT_RC" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as f:
    launch = json.load(f)
with open(sys.argv[2], encoding="utf-8") as f:
    inspect = json.load(f)
inspect_rc = int(sys.argv[3])

assert launch.get("ok") is True, f"launch not ok: {launch}"
assert launch.get("probe_init_verified") is True, f"probe_init_verified not true: {launch}"
launched_pid = launch.get("launched_pid")
assert isinstance(launched_pid, int) and launched_pid > 0, f"missing launched_pid: {launch}"

assert inspect.get("input_format") == "probe_jsonl", f"unexpected input_format: {inspect.get('input_format')}"
report = inspect["report"]
meta_state = report["probe_metadata"]
assert meta_state["state"] == "measured", f"probe_metadata not measured: {meta_state}"
meta = meta_state["value"]
assert meta["pid"] == launched_pid, f"PID mismatch: probe={meta['pid']} vs launched={launched_pid}"
assert meta["observer_active"] is True, f"observer_active must be true: {meta}"
assert meta["watcher_active"] is True, f"watcher_active must be true: {meta}"
assert meta["runloop_iterations"] > 0, f"runloop_iterations must be > 0: {meta}"
assert meta["discovered_body_symbols"] > 0, f"expected static SwiftUI body symbols in Food Truck: {meta}"

hitches_state = report["hitches"]
assert hitches_state["state"] == "measured", f"hitches not measured: {hitches_state}"
hitch_val = hitches_state["value"]
ev = inspect["evaluation"]
assert ev["measured_domains"] >= 1, f"measured_domains must be >= 1: {ev}"

forbidden_codes = {"UNVERIFIED_PROBE_EVIDENCE", "TELEMETRY_UNAVAILABLE", "HITCH_BUDGET_MISMATCH"}
violation_codes = [v["code"] for v in ev.get("violations", [])]
bad_codes = [c for c in violation_codes if c in forbidden_codes]
assert not bad_codes, f"probe integrity violation(s): {bad_codes} in {ev}"

body_evals_state = report.get("body_evaluations", {})
total_body_evals = (
    body_evals_state.get("value", {}).get("total_evals", 0)
    if body_evals_state.get("state") == "measured"
    else 0
)
discovered = report.get("discovered_body_symbols", [])
hitches = hitch_val.get("hitches", [])
top_frames = []
for h in hitches[:3]:
    top = h["frames"][0] if h.get("frames") else {}
    top_frames.append(
        f"{h['duration_ms']:.2f}ms (frames={len(h.get('frames', []))}, top={top.get('demangled_symbol') or top.get('symbol') or '<unresolved>'})"
    )

print(
    f"E2E VERIFIED: pid={meta['pid']} arch={meta['mach_arch']} "
    f"runloop_iterations={meta['runloop_iterations']} "
    f"scanned_user_images={meta['scanned_user_images']} "
    f"skipped_shared_cache_images={meta['skipped_shared_cache_images']} "
    f"static_discovered_body_symbols={meta['discovered_body_symbols']} "
    f"(body_counter_state={meta['body_counter_state']}, total_body_evals={total_body_evals}; "
    f"static Mach-O symbol discovery, not runtime body evaluations) "
    f"sample_views={discovered[:3]} "
    f"hitches={len(hitches)} max_hitch_ms={hitch_val['max_hitch_ms']:.2f} "
    f"measured_domains={ev['measured_domains']} budget_passed={ev['passed']} (inspect_rc={inspect_rc})"
)
if top_frames:
    print("  captured real hitches:", "; ".join(top_frames))
PY

echo "=== [5/5] Uninstall app, release leased simulator, and verify clean shutdown ==="
xcrun simctl terminate "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
xcrun simctl uninstall "$UDID" "$BUNDLE_ID"
INSTALLED_BUNDLE_ID=""
sim_lease_release

BOOTED_JSON_FILE="$WORK_DIR/sim-booted-after.json"
xcrun simctl list devices booted -j > "$BOOTED_JSON_FILE"
OUR_STILL_BOOTED="$(
  python3 - "$UDID" "$BOOTED_JSON_FILE" <<'PY'
import json, sys
target = sys.argv[1].lower()
with open(sys.argv[2], encoding="utf-8") as f:
    data = json.load(f)
booted = [d["udid"] for devs in data.get("devices", {}).values() for d in devs]
still = any(u.lower() == target for u in booted)
print(f"{1 if still else 0} {len(booted)}")
PY
)"
read -r STILL_UP TOTAL_BOOTED <<< "$OUR_STILL_BOOTED"
if [ "$STILL_UP" != "0" ]; then
  echo "error: simulator $UDID is still booted after shutdown" >&2
  xcrun simctl list devices booted >&2
  exit 1
fi
echo "verified: simulator $UDID shut down cleanly (total booted on host: $TOTAL_BOOTED)"
echo "evidence preserved in: $SAVED_JSONL"
