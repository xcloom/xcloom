#!/usr/bin/env bash
# Reproducible stock vs built-in pre-boot slim iOS Simulator benchmark.
#
# Measures a single Shutdown iPhone simulator across N rounds (default: 1),
# alternating phase order on even rounds (`slim -> stock` on odd rounds,
# `stock -> slim` on even rounds) to neutralize dyld shared-cache warmup bias:
#   - `XCLOOM_SIM_PREFER_BUILTIN_SLIM=1 xcloom sim boot <UDID>`          (builtin-preboot-slim)
#   - `XCLOOM_SIM_PREFER_BUILTIN_SLIM=1 xcloom sim boot <UDID> --stock`  (stock, pre-boot plist restored)
#
# After each boot, waits for daemons to settle (default 10s), queries
# `xcloom sim status --json` for exact `launchd_sim` daemon process count and
# macOS `proc_pid_rusage` `ri_phys_footprint` (`phys_footprint_bytes`), asserts
# strict phase/metric invariants (fail closed on RSS fallback or mode mismatch),
# then shuts down the simulator before the next phase and on exit.
#
# Never touches simulators that were already booted before this script started.
set -euo pipefail

UDID=""
XCLOOM_CMD="${XCLOOM_BIN:-xcloom}"
OUT_JSON=""
SETTLE_SECS="10"
ROUNDS="1"
SHUTDOWN_WAIT_SECS="30"
FOR_PATH=""

usage() {
  cat <<'EOF'
Usage: scripts/bench/bench-sim-slim-vs-stock.sh [options]

Options:
  --udid <UDID>         Target a specific Shutdown iPhone simulator UDID.
                        If omitted, auto-selects one available Shutdown iPhone
                        simulator and leaves all already-booted simulators untouched.
  --xcloom <BIN>        Path or command name for xcloom binary (default: $XCLOOM_BIN or "xcloom").
  --for <APP_OR_REPO>   Pass `--for <path>` to `xcloom sim boot` for app-aware auto-slim benchmarking.
  --out <JSON_PATH>     Write structured benchmark JSON report to this path.
  --settle-secs <N>     Seconds to wait after boot before sampling sim status (default: 10).
  --rounds <N>          Number of slim/stock comparison rounds (default: 1; even rounds
                        alternate stock -> slim to neutralize dyld warmup bias).
  -h, --help            Show this help text and exit.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --udid)
      [ $# -ge 2 ] || { echo "bench-sim-slim-vs-stock: --udid requires a value" >&2; exit 2; }
      UDID="$2"
      shift 2
      ;;
    --udid=*)
      UDID="${1#--udid=}"
      shift
      ;;
    --xcloom)
      [ $# -ge 2 ] || { echo "bench-sim-slim-vs-stock: --xcloom requires a path" >&2; exit 2; }
      XCLOOM_CMD="$2"
      shift 2
      ;;
    --xcloom=*)
      XCLOOM_CMD="${1#--xcloom=}"
      shift
      ;;
    --for)
      [ $# -ge 2 ] || { echo "bench-sim-slim-vs-stock: --for requires a path" >&2; exit 2; }
      FOR_PATH="$2"
      shift 2
      ;;
    --for=*)
      FOR_PATH="${1#--for=}"
      shift
      ;;
    --out)
      [ $# -ge 2 ] || { echo "bench-sim-slim-vs-stock: --out requires a file path" >&2; exit 2; }
      OUT_JSON="$2"
      shift 2
      ;;
    --out=*)
      OUT_JSON="${1#--out=}"
      shift
      ;;
    --settle-secs)
      [ $# -ge 2 ] || { echo "bench-sim-slim-vs-stock: --settle-secs requires an integer" >&2; exit 2; }
      SETTLE_SECS="$2"
      shift 2
      ;;
    --settle-secs=*)
      SETTLE_SECS="${1#--settle-secs=}"
      shift
      ;;
    --rounds)
      [ $# -ge 2 ] || { echo "bench-sim-slim-vs-stock: --rounds requires a positive integer" >&2; exit 2; }
      ROUNDS="$2"
      shift 2
      ;;
    --rounds=*)
      ROUNDS="${1#--rounds=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "bench-sim-slim-vs-stock: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$SETTLE_SECS" in
  ''|*[!0-9]*)
    echo "bench-sim-slim-vs-stock: --settle-secs must be a non-negative integer, got '$SETTLE_SECS'" >&2
    exit 2
    ;;
esac

case "$ROUNDS" in
  ''|*[!0-9]*)
    echo "bench-sim-slim-vs-stock: --rounds must be a positive integer, got '$ROUNDS'" >&2
    exit 2
    ;;
esac
if [ "$ROUNDS" -lt 1 ]; then
  echo "bench-sim-slim-vs-stock: --rounds must be >= 1, got '$ROUNDS'" >&2
  exit 2
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "bench-sim-slim-vs-stock: macOS (Darwin) with Xcode Simulator is required" >&2
  exit 1
fi

if ! command -v xcrun >/dev/null 2>&1; then
  echo "bench-sim-slim-vs-stock: xcrun not found in PATH" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "bench-sim-slim-vs-stock: python3 not found in PATH" >&2
  exit 1
fi

if [[ "$XCLOOM_CMD" == */* ]]; then
  if [ ! -x "$XCLOOM_CMD" ]; then
    echo "bench-sim-slim-vs-stock: xcloom binary is not executable: $XCLOOM_CMD" >&2
    exit 1
  fi
else
  if ! command -v "$XCLOOM_CMD" >/dev/null 2>&1; then
    echo "bench-sim-slim-vs-stock: xcloom binary not found in PATH: $XCLOOM_CMD" >&2
    exit 1
  fi
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-sim-bench.XXXXXX")"
BOOTED_BY_SCRIPT=0
TARGET_UDID=""
TARGET_NAME=""
TARGET_RUNTIME=""

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$BOOTED_BY_SCRIPT" -eq 1 ] && [ -n "$TARGET_UDID" ]; then
    "$XCLOOM_CMD" sim shutdown "$TARGET_UDID" >/dev/null 2>&1 || xcrun simctl shutdown "$TARGET_UDID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Resolve target simulator strictly from currently Shutdown devices.
xcrun simctl list devices available --json > "$TMP_DIR/devices.json"
SELECTED_INFO="$(python3 -I - "$TMP_DIR/devices.json" "$UDID" <<'PY'
import json, re, sys

devices_path, requested = sys.argv[1], sys.argv[2].strip()
with open(devices_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

devices_by_runtime = data.get("devices") or {}

def runtime_version_key(rt_id: str):
    nums = [int(x) for x in re.findall(r"\d+", rt_id)]
    return tuple(nums)

candidates = []
for rt_id, devs in devices_by_runtime.items():
    if not isinstance(devs, list):
        continue
    for d in devs:
        if not d.get("isAvailable", False):
            continue
        udid = str(d.get("udid", "")).strip()
        name = str(d.get("name", "")).strip()
        state = str(d.get("state", "")).strip()
        if requested:
            if udid.upper() == requested.upper():
                if state.lower() != "shutdown":
                    sys.stderr.write(
                        f"bench-sim-slim-vs-stock: refusing to touch simulator {udid} ({name}) "
                        f"because its current state is '{state}', not 'Shutdown'\n"
                    )
                    raise SystemExit(1)
                print(f"{udid}\t{name}\t{rt_id}")
                raise SystemExit(0)
        else:
            if "iOS" not in rt_id:
                continue
            # Restrict auto-selection strictly to Apple stock model names (e.g. "iPhone 17 Pro"),
            # skipping custom project-named simulators.
            if not re.match(r"^iPhone( |$)", name):
                continue
            if state.lower() != "shutdown":
                continue
            candidates.append((runtime_version_key(rt_id), name, udid, rt_id))

if requested:
    sys.stderr.write(f"bench-sim-slim-vs-stock: requested UDID not found among available simulators: {requested}\n")
    raise SystemExit(1)

if not candidates:
    sys.stderr.write("bench-sim-slim-vs-stock: no available Shutdown stock iPhone simulator found\n")
    raise SystemExit(1)

candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
_, best_name, best_udid, best_rt = candidates[0]
print(f"{best_udid}\t{best_name}\t{best_rt}")
PY
)"

TARGET_UDID="$(printf '%s' "$SELECTED_INFO" | awk -F'\t' '{print $1}')"
TARGET_NAME="$(printf '%s' "$SELECTED_INFO" | awk -F'\t' '{print $2}')"
TARGET_RUNTIME="$(printf '%s' "$SELECTED_INFO" | awk -F'\t' '{print $3}')"

if [ -z "$TARGET_UDID" ]; then
  echo "bench-sim-slim-vs-stock: failed to resolve target simulator UDID" >&2
  exit 1
fi

wait_for_shutdown() {
  local udid="$1"
  local waited=0
  "$XCLOOM_CMD" sim shutdown "$udid" >/dev/null 2>&1 || xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
  while [ "$waited" -lt "$SHUTDOWN_WAIT_SECS" ]; do
    local state
    xcrun simctl list devices --json > "$TMP_DIR/wait-devices.json" 2>/dev/null || : > "$TMP_DIR/wait-devices.json"
    state="$(python3 -I - "$udid" "$TMP_DIR/wait-devices.json" <<'PY'
import json, sys
target, dev_path = sys.argv[1].upper(), sys.argv[2]
try:
    with open(dev_path, "r", encoding="utf-8") as fh:
        raw = fh.read().strip()
    if not raw:
        print("")
        raise SystemExit(0)
    data = json.loads(raw)
except Exception:
    print("")
    raise SystemExit(0)
for devs in (data.get("devices") or {}).values():
    for d in devs:
        if str(d.get("udid", "")).upper() == target:
            print(d.get("state", ""))
            raise SystemExit(0)
print("")
PY
)"
    if [ "$state" = "Shutdown" ]; then
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  echo "bench-sim-slim-vs-stock: timed out waiting for $udid to reach Shutdown" >&2
  return 1
}

# True cross-process monotonic kernel uptime (CLOCK_UPTIME_RAW on macOS, immune to NTP jumps).
now_monotonic() {
  python3 -I -c 'import time; print(f"{time.clock_gettime(time.CLOCK_UPTIME_RAW):.6f}")'
}

run_phase() {
  local round_idx="$1"
  local phase_name="$2"
  local extra_flag="$3"
  local boot_out="$TMP_DIR/boot-r${round_idx}-${phase_name}.json"
  local status_out="$TMP_DIR/status-r${round_idx}-${phase_name}.json"
  local meta_out="$TMP_DIR/meta-r${round_idx}-${phase_name}.json"

  local t0 t1
  t0="$(now_monotonic)"
  BOOTED_BY_SCRIPT=1
  if [ "$phase_name" = "stock" ]; then
    XCLOOM_SIM_PREFER_BUILTIN_SLIM=1 "$XCLOOM_CMD" sim boot "$TARGET_UDID" --stock --json > "$boot_out"
  elif [ -n "$FOR_PATH" ]; then
    XCLOOM_SIM_PREFER_BUILTIN_SLIM=1 "$XCLOOM_CMD" sim boot "$TARGET_UDID" --for "$FOR_PATH" --json > "$boot_out"
  else
    XCLOOM_SIM_PREFER_BUILTIN_SLIM=1 "$XCLOOM_CMD" sim boot "$TARGET_UDID" --json > "$boot_out"
  fi
  t1="$(now_monotonic)"

  if [ "$SETTLE_SECS" -gt 0 ]; then
    sleep "$SETTLE_SECS"
  fi

  "$XCLOOM_CMD" sim status --json > "$status_out"
  wait_for_shutdown "$TARGET_UDID"
  BOOTED_BY_SCRIPT=0

  python3 -I - "$round_idx" "$phase_name" "$TARGET_UDID" "$t0" "$t1" "$boot_out" "$status_out" "$meta_out" <<'PY'
import json, sys

round_idx, phase, target_udid, t0_s, t1_s, boot_path, status_path, meta_path = sys.argv[1:9]
wall_secs = round(float(t1_s) - float(t0_s), 3)

with open(boot_path, "r", encoding="utf-8") as fh:
    boot_doc = json.load(fh)
with open(status_path, "r", encoding="utf-8") as fh:
    status_doc = json.load(fh)

# Fail closed if memory_metric is missing or fell back from exact ri_phys_footprint.
memory_metric = status_doc.get("memory_metric")
if memory_metric != "ri_phys_footprint":
    sys.stderr.write(
        f"bench-sim-slim-vs-stock: round {round_idx} {phase} phase expected memory_metric='ri_phys_footprint', "
        f"got {memory_metric!r} (rusage_pids={status_doc.get('total_rusage_pids')}, "
        f"rss_fallback_pids={status_doc.get('total_rss_fallback_pids')})\n"
    )
    raise SystemExit(1)

entry = None
for item in status_doc.get("booted") or []:
    if str(item.get("udid", "")).upper() == target_udid.upper():
        entry = item
        break

if entry is None:
    sys.stderr.write(
        f"bench-sim-slim-vs-stock: booted simulator {target_udid} not found in `xcloom sim status --json` after round {round_idx} {phase} boot\n"
    )
    raise SystemExit(1)

fp_bytes = entry.get("phys_footprint_bytes")
if fp_bytes is None:
    sys.stderr.write(
        f"bench-sim-slim-vs-stock: missing phys_footprint_bytes in sim status for {target_udid}\n"
    )
    raise SystemExit(1)

detected_mode = str(entry.get("mode", ""))
boot_method = str(boot_doc.get("method", ""))
preboot_applied = bool(boot_doc.get("preboot_slim_applied", False))

if phase == "slim":
    if not preboot_applied:
        sys.stderr.write(
            f"bench-sim-slim-vs-stock: round {round_idx} slim phase expected preboot_slim_applied=true, got: {boot_doc}\n"
        )
        raise SystemExit(1)
    if "builtin-preboot-slim" not in boot_method:
        sys.stderr.write(
            f"bench-sim-slim-vs-stock: round {round_idx} slim phase expected boot_method containing 'builtin-preboot-slim', got: {boot_method!r}\n"
        )
        raise SystemExit(1)
    if detected_mode != "slim":
        sys.stderr.write(
            f"bench-sim-slim-vs-stock: round {round_idx} slim phase expected detected_mode='slim', got: {detected_mode!r}\n"
        )
        raise SystemExit(1)
elif phase == "stock":
    if preboot_applied:
        sys.stderr.write(
            f"bench-sim-slim-vs-stock: round {round_idx} stock phase expected preboot_slim_applied=false, got: {boot_doc}\n"
        )
        raise SystemExit(1)
    if detected_mode != "stock":
        sys.stderr.write(
            f"bench-sim-slim-vs-stock: round {round_idx} stock phase expected detected_mode='stock', got: {detected_mode!r}\n"
        )
        raise SystemExit(1)
else:
    sys.stderr.write(f"bench-sim-slim-vs-stock: unknown phase {phase!r}\n")
    raise SystemExit(1)

rec = {
    "round": int(round_idx),
    "phase": phase,
    "udid": target_udid,
    "detected_mode": detected_mode,
    "daemon_count": int(entry["daemon_count"]),
    "phys_footprint_bytes": int(fp_bytes),
    "phys_footprint_gib": round(int(fp_bytes) / (1024.0 ** 3), 3),
    "memory_metric": memory_metric,
    "rusage_pids": entry.get("rusage_pids"),
    "rss_fallback_pids": entry.get("rss_fallback_pids"),
    "boot_wall_seconds": wall_secs,
    "boot_report_elapsed_ms": boot_doc.get("elapsed_ms"),
    "boot_method": boot_method,
    "boot_backend": boot_doc.get("boot_backend"),
    "preboot_slim_applied": preboot_applied,
    "load_avg_1m": status_doc.get("load_avg_1m"),
}
with open(meta_path, "w", encoding="utf-8") as fh:
    json.dump(rec, fh, indent=2)
PY
}

# Run N rounds, alternating slim -> stock (odd) and stock -> slim (even) to neutralize warmup bias.
for round_idx in $(seq 1 "$ROUNDS"); do
  if [ $((round_idx % 2)) -eq 1 ]; then
    run_phase "$round_idx" "slim" ""
    run_phase "$round_idx" "stock" "--stock"
  else
    run_phase "$round_idx" "stock" "--stock"
    run_phase "$round_idx" "slim" ""
  fi
done

HOST_MODEL="$(sysctl -n hw.model 2>/dev/null || echo unknown)"
HOST_CHIP="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
HOST_OS="macOS $(sw_vers -productVersion 2>/dev/null || echo unknown) ($(sw_vers -buildVersion 2>/dev/null || echo unknown))"
HOST_XCODE="$(xcodebuild -version 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"
XCLOOM_VER="$("$XCLOOM_CMD" --version 2>/dev/null || echo unknown)"

python3 -I - \
  "$TMP_DIR" \
  "$ROUNDS" \
  "$TARGET_UDID" \
  "$TARGET_NAME" \
  "$TARGET_RUNTIME" \
  "$SETTLE_SECS" \
  "$HOST_MODEL" \
  "$HOST_CHIP" \
  "$HOST_OS" \
  "$HOST_XCODE" \
  "$XCLOOM_VER" \
  "$OUT_JSON" <<'PY'
import datetime, json, os, statistics, sys

(
    tmp_dir,
    rounds_s,
    udid,
    dev_name,
    runtime,
    settle_s,
    host_model,
    host_chip,
    host_os,
    host_xcode,
    xcloom_ver,
    out_json,
) = sys.argv[1:13]

rounds_n = int(rounds_s)
gib = 1024.0 ** 3

slim_samples = []
stock_samples = []
round_records = []

for r in range(1, rounds_n + 1):
    with open(os.path.join(tmp_dir, f"meta-r{r}-slim.json"), "r", encoding="utf-8") as fh:
        sl = json.load(fh)
    with open(os.path.join(tmp_dir, f"meta-r{r}-stock.json"), "r", encoding="utf-8") as fh:
        st = json.load(fh)
    for label, sample in (("slim", sl), ("stock", st)):
        if sample.get("memory_metric") != "ri_phys_footprint":
            sys.stderr.write(
                f"bench-sim-slim-vs-stock: round {r} {label} memory_metric was {sample.get('memory_metric')!r}, expected 'ri_phys_footprint'\n"
            )
            raise SystemExit(1)
    slim_samples.append(sl)
    stock_samples.append(st)
    round_records.append({
        "round": r,
        "order": "slim->stock" if (r % 2 == 1) else "stock->slim",
        "slim": sl,
        "stock": st,
    })

def summarize_phase(samples, phase_name):
    if len(samples) == 1:
        return samples[0]
    med_daemons = int(round(statistics.median(s["daemon_count"] for s in samples)))
    med_fp = int(round(statistics.median(s["phys_footprint_bytes"] for s in samples)))
    med_wall = round(float(statistics.median(s["boot_wall_seconds"] for s in samples)), 3)
    elapsed_vals = [s["boot_report_elapsed_ms"] for s in samples if s.get("boot_report_elapsed_ms") is not None]
    med_elapsed = int(round(statistics.median(elapsed_vals))) if elapsed_vals else None
    return {
        "phase": phase_name,
        "udid": udid,
        "aggregation": f"median_of_{len(samples)}_rounds",
        "detected_mode": samples[0]["detected_mode"],
        "daemon_count": med_daemons,
        "phys_footprint_bytes": med_fp,
        "phys_footprint_gib": round(med_fp / gib, 3),
        "memory_metric": "ri_phys_footprint",
        "boot_wall_seconds": med_wall,
        "boot_report_elapsed_ms": med_elapsed,
        "boot_method": samples[0]["boot_method"],
        "boot_backend": samples[0]["boot_backend"],
        "preboot_slim_applied": samples[0]["preboot_slim_applied"],
    }

slim = summarize_phase(slim_samples, "slim")
stock = summarize_phase(stock_samples, "stock")

stock_daemons = stock["daemon_count"]
slim_daemons = slim["daemon_count"]
daemon_saved = stock_daemons - slim_daemons
daemon_savings_pct = round((daemon_saved / stock_daemons) * 100.0, 1) if stock_daemons > 0 else 0.0

stock_fp = stock["phys_footprint_bytes"]
slim_fp = slim["phys_footprint_bytes"]
fp_saved_bytes = stock_fp - slim_fp
fp_saved_gib = round(fp_saved_bytes / gib, 3)
fp_savings_pct = round((fp_saved_bytes / stock_fp) * 100.0, 1) if stock_fp > 0 else 0.0

stock_boot = stock["boot_wall_seconds"]
slim_boot = slim["boot_wall_seconds"]
boot_delta_secs = round(slim_boot - stock_boot, 3)
boot_savings_pct = round(((stock_boot - slim_boot) / stock_boot) * 100.0, 1) if stock_boot > 0 else 0.0

report = {
    "benchmark": "sim-slim-vs-stock",
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "rounds_requested": rounds_n,
    "host": {
        "model": host_model,
        "chip": host_chip,
        "os": host_os,
        "xcode": host_xcode,
        "xcloom": xcloom_ver,
    },
    "simulator": {
        "udid": udid,
        "name": dev_name,
        "runtime": runtime,
        "settle_secs": int(settle_s),
    },
    "memory_metric": "ri_phys_footprint",
    "stock": stock,
    "builtin_preboot_slim": slim,
    "rounds": round_records,
    "comparison": {
        "daemon_count_saved": daemon_saved,
        "daemon_savings_pct": daemon_savings_pct,
        "phys_footprint_saved_bytes": fp_saved_bytes,
        "phys_footprint_saved_gib": fp_saved_gib,
        "phys_footprint_savings_pct": fp_savings_pct,
        "boot_wall_delta_seconds": boot_delta_secs,
        "boot_wall_savings_pct": boot_savings_pct,
    },
}

if out_json:
    parent = os.path.dirname(os.path.abspath(out_json))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")

print(f"Simulator: {dev_name} ({runtime}, settle={settle_s}s, rounds={rounds_n}, metric=ri_phys_footprint)")
print(f"Host: {host_model} / {host_chip} / {host_os} / {host_xcode}")
print()
print("| Mode | `launchd_sim` Daemons | `phys_footprint` (GiB) | Savings vs `stock` | Boot Time (s) |")
print("| --- | ---: | ---: | --- | ---: |")
print(
    f"| `stock` | {stock_daemons} | {stock['phys_footprint_gib']:.2f} GiB | baseline | {stock_boot:.2f} s |"
)
print(
    f"| `builtin-preboot-slim` | {slim_daemons} | {slim['phys_footprint_gib']:.2f} GiB | "
    f"{-daemon_savings_pct:+.1f}% daemons ({-daemon_saved:+d}), "
    f"{-fp_savings_pct:+.1f}% phys_footprint ({-fp_saved_gib:+.2f} GiB) | {slim_boot:.2f} s |"
)
if out_json:
    print()
    print(f"JSON written to: {out_json}")
PY
