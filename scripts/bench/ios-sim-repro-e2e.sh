#!/usr/bin/env bash
# Real end-to-end verification of `xcloom repro build-shim --platform ios-simulator`
# and `xcloom repro replay-sim` against real `apple/sample-food-truck`
# (pinned commit 3954a769e99f3cc53297d94f2b960ceb2665b3d6 from tests/corpus/corpus.json)
# inside a booted iOS Simulator.
#
# Shared-machine safety:
# - Picks an existing Shutdown iPhone simulator and boots it only through the machine's boot queue
#   (XCLOOM_SIM_BOOT_CMD or sim-boot on PATH, see scripts/lib/sim-lease.sh).
# - Shuts down ONLY the exact simulator UDID booted by this script on EXIT/INT/TERM.
# - Cleans up all temporary clones, DerivedData, and scratch dirs; preserves raw JSONL
#   runtime evidence and JSON reports in --out-dir (default: /tmp/xcloom-ios-sim-repro-e2e-out).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/lib/sim-lease.sh
source "$REPO_ROOT/scripts/lib/sim-lease.sh"
OUT_DIR="${XCLOOM_E2E_OUT_DIR:-/tmp/xcloom-ios-sim-repro-e2e-out}"
XCLOOM_BIN="${XCLOOM_BIN:-}"
PINNED_UDID="${XCLOOM_SIM_UDID:-${XCLOOM_ORACLE_SIM_UDID:-}}"

FOOD_TRUCK_REPO="https://github.com/apple/sample-food-truck.git"
FOOD_TRUCK_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
VIRTUAL_EPOCH_MS="1700000000000"

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --xcloom-bin)
      XCLOOM_BIN="$2"
      shift 2
      ;;
    --udid)
      PINNED_UDID="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--out-dir DIR] [--xcloom-bin PATH] [--udid SHUTDOWN_SIM_UDID]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

sim_boot_queue_resolve || exit 1

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-repro-e2e.XXXXXX")"
WE_BOOTED=0
APP_INSTALLED=0
UDID=""
BUNDLE_ID=""

cleanup() {
  local rc=$?
  if [ "$APP_INSTALLED" = "1" ] && [ -n "$UDID" ] && [ -n "$BUNDLE_ID" ]; then
    xcrun simctl terminate "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    xcrun simctl uninstall "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
  fi
  if [ "$WE_BOOTED" = "1" ] && [ -n "$UDID" ]; then
    xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true
  fi
  if [ -n "${TMPDIR_WORK:-}" ] && [ -d "$TMPDIR_WORK" ]; then
    rm -rf "$TMPDIR_WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

mkdir -p "$OUT_DIR"

# 1. Resolve or build xcloom binary (never on / or /tmp).
if [ -z "$XCLOOM_BIN" ]; then
  TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
  export CARGO_TARGET_DIR="$TARGET_DIR"
  if [ -x "$TARGET_DIR/debug/xcloom" ]; then
    XCLOOM_BIN="$TARGET_DIR/debug/xcloom"
  else
    echo "[1/8] Building xcloom CLI into $TARGET_DIR..."
    (cd "$REPO_ROOT" && cargo build -p xcloom-cli --bin xcloom --jobs 4)
    XCLOOM_BIN="$TARGET_DIR/debug/xcloom"
  fi
fi
if [ ! -x "$XCLOOM_BIN" ]; then
  echo "ERROR: xcloom binary not executable at $XCLOOM_BIN" >&2
  exit 1
fi
echo "[1/8] Using xcloom binary: $XCLOOM_BIN"

# 2. Gather candidate Shutdown native Xcode-named iPhone simulators (or validate pinned --udid / XCLOOM_ORACLE_SIM_UDID).
DEVICES_JSON="$TMPDIR_WORK/devices.json"
xcrun simctl list devices available -j > "$DEVICES_JSON"
CANDIDATE_UDIDS="$(python3 - "$DEVICES_JSON" "$PINNED_UDID" <<'PY'
import json, re, sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
pinned = sys.argv[2].strip()

NATIVE_IPHONE_RE = re.compile(
    r"^iPhone (?:SE|Air|X|XS|XR|[0-9]+[A-Za-z]*)(?: (?:Plus|Pro|Max|mini|Ultra|Air|e|\([0-9]+[a-z]{2} generation\)))*$"
)

all_devs = []
for runtime, devs in sorted(data.get("devices", {}).items()):
    if "iOS" not in runtime:
        continue
    for d in devs:
        all_devs.append((runtime, d))

if pinned:
    matched = [d for _rt, d in all_devs if str(d.get("udid", "")).lower() == pinned.lower()]
    if not matched:
        sys.stderr.write(f"ERROR: pinned simulator UDID '{pinned}' not found among available iOS devices\n")
        sys.exit(1)
    dev = matched[0]
    state = str(dev.get("state", ""))
    if state.lower() != "shutdown":
        sys.stderr.write(
            f"ERROR: pinned simulator '{dev.get('name')}' ({dev.get('udid')}) is '{state}' (expected Shutdown); "
            "refusing to adopt or shut down an already-booted simulator\n"
        )
        sys.exit(1)
    print(dev["udid"])
    sys.exit(0)

candidates = []
for runtime, d in all_devs:
    if not d.get("isAvailable", False):
        continue
    if str(d.get("state", "")).lower() != "shutdown":
        continue
    name = str(d.get("name", "")).strip()
    if "duo" in name.lower():
        continue
    if str(d.get("udid", "")).upper().startswith("0F6676FA"):
        continue
    if not NATIVE_IPHONE_RE.match(name):
        continue
    candidates.append((runtime, name, d["udid"]))

if not candidates:
    sys.stderr.write("ERROR: no available Shutdown native Xcode iPhone simulator found\n")
    sys.exit(1)

candidates.sort(key=lambda item: (item[0], item[1]))
for item in candidates:
    print(item[2])
PY
)"
if [ -z "$CANDIDATE_UDIDS" ]; then
  echo "ERROR: failed to select a Shutdown native Xcode iPhone simulator" >&2
  exit 1
fi
echo "[2/8] Found Shutdown native Xcode iPhone simulator candidates"

# 3. Compile iphonesimulator libXCLoomReproShim.dylib via `xcloom repro build-shim`.
SHIM_DYLIB="$TMPDIR_WORK/libXCLoomReproShim.dylib"
BUILD_SHIM_REPORT="$OUT_DIR/build-shim-report.json"
"$XCLOOM_BIN" repro build-shim --platform ios-simulator --out "$SHIM_DYLIB" --json > "$BUILD_SHIM_REPORT"
python3 - "$BUILD_SHIM_REPORT" "$SHIM_DYLIB" <<'PY'
import json, subprocess, sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    rep = json.load(fh)
assert rep.get("ok") is True, rep
assert rep.get("platform") == "ios-simulator", rep
assert rep.get("macho_platform_id") == 7, rep
assert rep.get("adhoc_signed") is True, rep

otool = subprocess.check_output(["/usr/bin/otool", "-l", sys.argv[2]], text=True)
assert "IOSSIMULATOR" in otool or "platform 7" in otool, otool
PY
echo "[3/8] Built verified IOSSIMULATOR (platform 7) shim -> $SHIM_DYLIB"

# 4. Clone pinned apple/sample-food-truck into $TMPDIR_WORK and build for iphonesimulator.
APP_REPO_DIR="$TMPDIR_WORK/sample-food-truck"
mkdir -p "$APP_REPO_DIR"
git -C "$APP_REPO_DIR" init -q
git -C "$APP_REPO_DIR" remote add origin "$FOOD_TRUCK_REPO"
echo "[4/8] Fetching apple/sample-food-truck @ ${FOOD_TRUCK_COMMIT:0:12}..."
git -C "$APP_REPO_DIR" fetch --depth 1 -q origin "$FOOD_TRUCK_COMMIT"
git -C "$APP_REPO_DIR" checkout -q --detach FETCH_HEAD

HOST_ARCH="$(uname -m)"
DERIVED_DATA="$TMPDIR_WORK/DerivedData"
echo "[5/8] Booting a Shutdown iPhone simulator via ${SIM_BOOT_QUEUE_ARGV[0]} and building Food Truck..."
SIM_BOOT_LOG="$TMPDIR_WORK/sim-boot.log"
for CAND in $CANDIDATE_UDIDS; do
  set +e
  sim_boot_queue_run "$CAND" > "$SIM_BOOT_LOG" 2>&1
  SIM_BOOT_RC=$?
  set -e
  cat "$SIM_BOOT_LOG"
  if grep -qi "already booted" "$SIM_BOOT_LOG"; then
    echo "INFO: simulator $CAND was booted concurrently by another process; trying next Shutdown candidate" >&2
    continue
  fi
  UDID="$CAND"
  WE_BOOTED=1
  if [ "$SIM_BOOT_RC" -ne 0 ]; then
    echo "ERROR: boot queue failed for $UDID (rc=$SIM_BOOT_RC)" >&2
    exit "$SIM_BOOT_RC"
  fi
  break
done
if [ "$WE_BOOTED" != "1" ] || [ -z "$UDID" ]; then
  echo "ERROR: could not exclusively boot any Shutdown iPhone simulator" >&2
  exit 1
fi

xcodebuild \
  -project "$APP_REPO_DIR/Food Truck.xcodeproj" \
  -scheme "Food Truck" \
  -configuration Debug \
  -sdk iphonesimulator \
  -destination "id=$UDID" \
  -derivedDataPath "$DERIVED_DATA" \
  CODE_SIGNING_ALLOWED=NO \
  ARCHS="$HOST_ARCH" \
  ONLY_ACTIVE_ARCH=YES \
  build > "$TMPDIR_WORK/xcodebuild.log" 2>&1 || {
    echo "ERROR: xcodebuild failed for apple/sample-food-truck; tail of log:" >&2
    tail -n 60 "$TMPDIR_WORK/xcodebuild.log" >&2
    exit 1
  }

APP_BUNDLE="$DERIVED_DATA/Build/Products/Debug-iphonesimulator/Food Truck.app"
if [ ! -d "$APP_BUNDLE" ]; then
  echo "ERROR: expected built app at $APP_BUNDLE" >&2
  exit 1
fi
BUNDLE_ID="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$APP_BUNDLE/Info.plist")"
xcrun simctl install "$UDID" "$APP_BUNDLE"
APP_INSTALLED=1
echo "[5/8] Installed real Food Truck ($BUNDLE_ID) onto booted simulator $UDID"

# 6. Generate per-run mode-0600 key, slice SQLite state, and pack encrypted .xclr capsule.
KEY_FILE="$TMPDIR_WORK/repro.key"
"$XCLOOM_BIN" repro keygen --out "$KEY_FILE" --json > "$TMPDIR_WORK/keygen.json"

CAPTURE_DIR="$TMPDIR_WORK/capture"
mkdir -p "$CAPTURE_DIR/sqlite"

RAW_SQLITE="$TMPDIR_WORK/raw_foodtruck.sqlite"
sqlite3 "$RAW_SQLITE" <<'SQL'
CREATE TABLE truck_orders (
  id INTEGER PRIMARY KEY,
  truck_name TEXT NOT NULL,
  item_count INTEGER NOT NULL,
  auth_token TEXT NOT NULL
);
INSERT INTO truck_orders (id, truck_name, item_count, auth_token)
VALUES
  (1, 'waffle-wagon', 7, 'SECRET_FOODTRUCK_SQLITE_TOKEN_9981'),
  (2, 'taco-express', 3, 'SECRET_FOODTRUCK_UNSELECTED_ROW_5510');
SQL

"$XCLOOM_BIN" repro slice-sqlite \
  --source "$RAW_SQLITE" \
  --out "$CAPTURE_DIR/sqlite/orders.sqlite" \
  --query "SELECT id FROM truck_orders WHERE id = 1" \
  --json > "$TMPDIR_WORK/slice.json"

cat > "$CAPTURE_DIR/virtual_clock.json" <<JSON
{"anchor_unix_ms":$VIRTUAL_EPOCH_MS,"timezone_iana":"UTC","locale_id":"en_US"}
JSON

cat > "$CAPTURE_DIR/user_defaults.json" <<'JSON'
{
  "selectedTruck": "waffle-wagon",
  "reproOrderBatch": 7,
  "reproEpochPinned": true,
  "apiToken": "SECRET_FOODTRUCK_DEFAULTS_TOKEN_4421"
}
JSON

python3 - "$CAPTURE_DIR/network_exchanges.json" <<'PY'
import base64, json, sys

body_obj = {
    "truck": "waffle-wagon",
    "status": "open",
    "orders_pending": 7,
    "access_token": "SECRET_FOODTRUCK_HTTP_TOKEN_7732",
}
body_b64 = base64.b64encode(json.dumps(body_obj).encode("utf-8")).decode("ascii")
exchanges = [
    {
        "method": "GET",
        "path_and_query": "/api/v1/trucks/featured?region=us-west&api_key=SECRET_FOODTRUCK_QUERY_3319",
        "request_headers": {
            "authorization": "Bearer SECRET_FOODTRUCK_BEARER_8819"
        },
        "status": 200,
        "response_headers": {
            "content-type": "application/json"
        },
        "body": {
            "kind": "bytes",
            "data": body_b64
        }
    }
]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(exchanges, fh, indent=2)
PY

CAPSULE_PATH="$TMPDIR_WORK/foodtruck.xclr"
"$XCLOOM_BIN" repro pack \
  --input-dir "$CAPTURE_DIR" \
  --out "$CAPSULE_PATH" \
  --key-file "$KEY_FILE" \
  --json > "$TMPDIR_WORK/pack.json"
echo "[6/8] Packed encrypted XCLR capsule -> $CAPSULE_PATH"

# 7. Run `xcloom repro replay-sim` against real Food Truck on the booted simulator.
EVIDENCE_JSONL="$OUT_DIR/repro-evidence.jsonl"
REPLAY_REPORT="$OUT_DIR/replay-sim-report.json"
rm -f "$EVIDENCE_JSONL" "$REPLAY_REPORT"

echo "[7/8] Running xcloom repro replay-sim against $BUNDLE_ID on $UDID..."
"$XCLOOM_BIN" repro replay-sim \
  --capsule "$CAPSULE_PATH" \
  --key-file "$KEY_FILE" \
  --udid "$UDID" \
  --bundle-id "$BUNDLE_ID" \
  --shim-dylib "$SHIM_DYLIB" \
  --timeout-secs 6 \
  --hydrate-container true \
  --serve-http-mocks true \
  --terminate-existing \
  --evidence-log "$EVIDENCE_JSONL" \
  --json > "$REPLAY_REPORT"

# 8. Verify container hydration, live shim injection, honest HTTP accounting, and tmp cleanup.
DATA_CONTAINER="$(xcrun simctl get_app_container "$UDID" "$BUNDLE_ID" data)"
PREFS_PLIST="$DATA_CONTAINER/Library/Preferences/$BUNDLE_ID.plist"
SQLITE_IN_CONTAINER="$DATA_CONTAINER/Documents/orders.sqlite"

plutil -lint "$PREFS_PLIST" >/dev/null

python3 - "$REPLAY_REPORT" "$EVIDENCE_JSONL" "$PREFS_PLIST" "$SQLITE_IN_CONTAINER" "$DATA_CONTAINER" "$CAPSULE_PATH" "$KEY_FILE" "$VIRTUAL_EPOCH_MS" <<'PY'
import json, os, plistlib, sqlite3, sys

report_path, evidence_path, prefs_path, sqlite_path, data_container, capsule_path, key_path, expected_epoch_s = sys.argv[1:]
expected_epoch = int(expected_epoch_s)

with open(report_path, "r", encoding="utf-8") as fh:
    report = json.load(fh)
with open(evidence_path, "r", encoding="utf-8") as fh:
    ev_lines = [json.loads(line) for line in fh if line.strip()]
with open(key_path, "r", encoding="utf-8") as fh:
    raw_key = fh.read().strip()

assert report.get("ok") is True, report
assert report.get("shim_platform_id") == 7, report
assert report.get("virtual_epoch_ms") == expected_epoch, report
assert int(report.get("launched_pid", 0)) > 0, report
assert int(report.get("hydrated_file_count", 0)) >= 7, report
assert report.get("tmp_artifacts_cleaned") is True, report
assert report.get("container_state") == "hydrated_replaced", report
assert not os.path.exists(os.path.join(data_container, "tmp", "libXCLoomReproShim.dylib")), (
    "injected shim dylib must be removed from container tmp/ on exit"
)

# Proof 1: Real simulator Data container has hydrated UserDefaults plist + sliced SQLite DB.
with open(prefs_path, "rb") as fh:
    prefs = plistlib.load(fh)
assert prefs.get("selectedTruck") == "waffle-wagon", prefs
assert prefs.get("reproOrderBatch") == 7, prefs
assert prefs.get("reproEpochPinned") is True, prefs
assert "SECRET_FOODTRUCK_" not in str(prefs), f"plaintext secret leaked into UserDefaults plist: {prefs}"

conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
rows = conn.execute("SELECT id, truck_name, item_count, auth_token FROM truck_orders").fetchall()
conn.close()
assert len(rows) == 1 and rows[0][0] == 1 and rows[0][1] == "waffle-wagon" and rows[0][2] == 7, rows
assert "SECRET_FOODTRUCK_" not in str(rows[0][3]), f"plaintext secret leaked into SQLite slice: {rows}"

# Proof 2: Live Food-Truck process loaded libXCLoomReproShim.dylib and initialized virtual clock.
init_events = [e for e in ev_lines if e.get("event") == "repro_shim_init"]
assert len(init_events) >= 1, ev_lines
ev = init_events[-1]
assert ev.get("pid") == report["launched_pid"], (ev, report["launched_pid"])
assert ev.get("clock_enabled") is True, ev
assert ev.get("epoch_ms") == expected_epoch, ev
assert ev.get("clock_gettime_epoch_ms") == expected_epoch, ev
assert ev["user_defaults"]["exists"] is True and ev["user_defaults"]["header_valid"] is True, ev
assert ev["sqlite"]["exists"] is True and ev["sqlite"]["header_valid"] is True, ev
assert ev["http_replay_probe"]["ok"] is True and ev["http_replay_probe"]["status"] == 200, ev

# Proof 3: Honest HTTP accounting — shim self-probe is tracked separately from app_hits.
# Note: apple/sample-food-truck is an offline sample app (app_hits == 0); app-side
# UserDefaults, SQLite, Date(), and URLSession app_hits >= 1 are proved in ios_sim_repro_oracle.
http_srv = report["http_mock_server"]
assert http_srv.get("enabled") is True, http_srv
assert int(http_srv.get("port", 0)) > 0, http_srv
assert int(http_srv.get("shim_probe_hits", 0)) == 1, http_srv
assert int(http_srv.get("app_hits", -1)) == 0, http_srv
assert int(http_srv.get("hit_count", -1)) == 0, http_srv

# Zero plaintext secrets or raw key in capsule, evidence, or JSON report.
for path_to_scan in [capsule_path, evidence_path, report_path, prefs_path, sqlite_path]:
    raw_bytes = open(path_to_scan, "rb").read()
    assert b"SECRET_FOODTRUCK_" not in raw_bytes, f"plaintext secret leaked in {path_to_scan}"
    assert raw_key.encode("ascii") not in raw_bytes, f"raw encryption key leaked in {path_to_scan}"

print("VERIFIED REAL apple/sample-food-truck PIPELINE (see ios_sim_repro_oracle for positive-control app_hits>=1):")
print(f"  launched_pid           = {report['launched_pid']}")
print(f"  virtual_epoch_ms       = {ev['epoch_ms']} (shim clock_gettime={ev['clock_gettime_epoch_ms']})")
print(f"  hydrated_file_count    = {report['hydrated_file_count']} (clonefile={report['hydration']['clonefile_count']}, container_state={report['container_state']}, tmp_cleaned={report['tmp_artifacts_cleaned']})")
print(f"  container_prefs_plist  = {prefs_path}")
print(f"  container_sqlite_slice = {sqlite_path}")
print(f"  http_mock_server       = port={http_srv['port']} app_hits={http_srv['app_hits']} shim_probe_hits={http_srv['shim_probe_hits']} probe_status={ev['http_replay_probe']['status']}")
print(f"  preserved_evidence     = {evidence_path}")
print(f"  preserved_report       = {report_path}")
PY

echo "[8/8] PASS: ios-sim-repro-e2e.sh completed cleanly (simulator $UDID will shut down on exit)."
