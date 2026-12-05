#!/usr/bin/env bash
# Reproducible real-simulator `matrix-act` timing harness.
#
# Runs `xcloom-canvas`'s `matrix_act_oracle` in `--release` mode on a single
# booted slim iPhone simulator for N rounds (default 3), ALWAYS verifies that
# the oracle's own simulator UDID is Shutdown afterward (even if the test
# failed, without false-positives from unrelated simulators on a shared Mac),
# optionally saves the real 2x2 composite PNG and structured JSON report, and
# prints a markdown timing summary table.
set -euo pipefail

ROUNDS="3"
OUT_JSON=""
SAVE_PNG=""

usage() {
  cat <<'EOF'
Usage: scripts/bench/bench-matrix-act.sh [options]

Options:
  --rounds <N>        Timed matrix-act rounds on one booted slim simulator (1..=10, default: 3).
  --out <JSON_PATH>   Write structured JSON timing report with host metadata to this path.
  --save-png <PNG>    Copy the verified 2x2 composite PNG from round 1 to this path.
  -h, --help          Show this help text and exit.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --rounds)
      [ $# -ge 2 ] || { echo "bench-matrix-act: --rounds requires an integer" >&2; exit 2; }
      ROUNDS="$2"
      shift 2
      ;;
    --rounds=*)
      ROUNDS="${1#--rounds=}"
      shift
      ;;
    --out)
      [ $# -ge 2 ] || { echo "bench-matrix-act: --out requires a file path" >&2; exit 2; }
      OUT_JSON="$2"
      shift 2
      ;;
    --out=*)
      OUT_JSON="${1#--out=}"
      shift
      ;;
    --save-png)
      [ $# -ge 2 ] || { echo "bench-matrix-act: --save-png requires a file path" >&2; exit 2; }
      SAVE_PNG="$2"
      shift 2
      ;;
    --save-png=*)
      SAVE_PNG="${1#--save-png=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "bench-matrix-act: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$ROUNDS" in
  ''|*[!0-9]*)
    echo "bench-matrix-act: --rounds must be an integer in 1..=10, got '$ROUNDS'" >&2
    exit 2
    ;;
esac
if [ "$ROUNDS" -lt 1 ] || [ "$ROUNDS" -gt 10 ]; then
  echo "bench-matrix-act: --rounds must be in 1..=10, got '$ROUNDS'" >&2
  exit 2
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "bench-matrix-act: macOS (Darwin) with Xcode Simulator is required" >&2
  exit 1
fi

for tool in cargo xcrun python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "bench-matrix-act: required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-matrix-act-bench.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

RAW_TIMING_JSON="$TMP_DIR/raw-timing.json"
ORACLE_LOG="$TMP_DIR/oracle.log"
DEVICES_AFTER_JSON="$TMP_DIR/devices-after.json"

# Capture cargo test exit status without letting `set -e` skip the leak check!
rc=0
set +e
(
  cd "$REPO_ROOT"
  export XCLOOM_ORACLE_BENCH_ROUNDS="$ROUNDS"
  export XCLOOM_ORACLE_TIMING_JSON="$RAW_TIMING_JSON"
  if [ -n "$SAVE_PNG" ]; then
    export XCLOOM_ORACLE_SAVE_PNG="$SAVE_PNG"
  fi
  cargo test --release -p xcloom-canvas --features oracle-tests --test matrix_act_oracle -- --nocapture
) 2>&1 | tee "$ORACLE_LOG"
rc="${PIPESTATUS[0]}"
set -e

# Always check the oracle's OWN simulator UDID (avoiding false positives from unrelated
# simulators booted by other projects on a shared Mac).
ORACLE_UDID="$(python3 -I - "$RAW_TIMING_JSON" "$ORACLE_LOG" <<'PY'
import json, os, re, sys

raw_path, log_path = sys.argv[1], sys.argv[2]
udid = ""
if os.path.isfile(raw_path):
    try:
        with open(raw_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        udid = str((doc.get("simulator") or {}).get("udid", "")).strip()
    except Exception:
        udid = ""

if not udid and os.path.isfile(log_path):
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        log_txt = fh.read()
    m = re.search(
        r"XCLOOM_ORACLE_SIM_UDID=([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})",
        log_txt,
    )
    if not m:
        m = re.search(
            r"(?:boot_device_with\(|simulator )([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})",
            log_txt,
        )
    if m:
        udid = m.group(1).strip()

print(udid)
PY
)"

LEAK_DETECTED=0
if [ -n "$ORACLE_UDID" ]; then
  xcrun simctl list devices --json > "$DEVICES_AFTER_JSON"
  ORACLE_STATE="$(python3 -I - "$ORACLE_UDID" "$DEVICES_AFTER_JSON" <<'PY'
import json, sys

target, dev_path = sys.argv[1].upper(), sys.argv[2]
with open(dev_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

for devs in (data.get("devices") or {}).values():
    if not isinstance(devs, list):
        continue
    for d in devs:
        if str(d.get("udid", "")).upper() == target:
            print(str(d.get("state", "")).strip())
            raise SystemExit(0)
print("Unknown")
PY
)"
  if [ "$(printf '%s' "$ORACLE_STATE" | tr '[:upper:]' '[:lower:]')" != "shutdown" ]; then
    echo "bench-matrix-act: FAIL leaked oracle simulator $ORACLE_UDID (state=$ORACLE_STATE, expected Shutdown)" >&2
    LEAK_DETECTED=1
  fi
elif [ "$rc" -eq 0 ]; then
  echo "bench-matrix-act: FAIL could not identify oracle simulator UDID from $RAW_TIMING_JSON or oracle log" >&2
  exit 1
fi

if [ "$rc" -ne 0 ]; then
  echo "bench-matrix-act: oracle test failed with exit code $rc (oracle_udid=${ORACLE_UDID:-none}, leaked=$LEAK_DETECTED)" >&2
  exit "$rc"
fi

if [ "$LEAK_DETECTED" -ne 0 ]; then
  exit 1
fi

if [ ! -f "$RAW_TIMING_JSON" ]; then
  echo "bench-matrix-act: oracle did not write timing JSON to $RAW_TIMING_JSON" >&2
  exit 1
fi

HOST_MODEL="$(sysctl -n hw.model 2>/dev/null || echo unknown)"
HOST_CHIP="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
HOST_OS="macOS $(sw_vers -productVersion 2>/dev/null || echo unknown) ($(sw_vers -buildVersion 2>/dev/null || echo unknown))"
HOST_XCODE="$(xcodebuild -version 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"

python3 -I - \
  "$RAW_TIMING_JSON" \
  "$OUT_JSON" \
  "$SAVE_PNG" \
  "$HOST_MODEL" \
  "$HOST_CHIP" \
  "$HOST_OS" \
  "$HOST_XCODE" <<'PY'
import datetime, json, os, sys

raw_path, out_json, save_png, host_model, host_chip, host_os, host_xcode = sys.argv[1:8]
with open(raw_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

doc["timestamp_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
doc["host"] = {
    "model": host_model,
    "chip": host_chip,
    "os": host_os,
    "xcode": host_xcode,
}
doc["leaked_simulators"] = 0
if save_png:
    doc["saved_png_path"] = save_png

if out_json:
    parent = os.path.dirname(os.path.abspath(out_json))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")

sim = doc.get("simulator") or {}
summary = doc.get("summary") or {}
rounds = doc.get("rounds") or []

print()
print(
    f"Simulator: {sim.get('name', 'unknown')} ({sim.get('runtime', 'unknown')}, "
    f"boot={sim.get('boot_elapsed_ms', 0)} ms, method={sim.get('boot_method', 'unknown')}, "
    f"leaked_simulators=0)"
)
print(f"Host: {host_model} / {host_chip} / {host_os} / {host_xcode}")
print(
    f"Composite: {doc.get('composite_width_px', 0)}x{doc.get('composite_height_px', 0)} px "
    f"({doc.get('composite_png_bytes', 0)} bytes)"
)
print()
print("| Round | Wall (s) | Elapsed (ms) | Cells | Changed | Findings | PNG Bytes |")
print("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for r in rounds:
    print(
        f"| {r['round']} | {r['wall_seconds']:.3f} s | {r['elapsed_ms']} ms | "
        f"{r['cells_count']} | {r['changed_cells_count']} | {r['total_findings_count']} | "
        f"{r['composite_png_bytes']} |"
    )
print()
print("| Metric | Wall (s) | Elapsed (ms) |")
print("| --- | ---: | ---: |")
print(
    f"| Min | {summary['min_wall_seconds']:.3f} s | {summary['min_elapsed_ms']} ms |"
)
print(
    f"| Median ({summary['rounds']} rounds) | {summary['median_wall_seconds']:.3f} s | "
    f"{summary['median_elapsed_ms']} ms |"
)
print(
    f"| Max | {summary['max_wall_seconds']:.3f} s | {summary['max_elapsed_ms']} ms |"
)
if out_json:
    print()
    print(f"JSON written to: {out_json}")
if save_png:
    print(f"Composite PNG saved to: {save_png}")
PY
