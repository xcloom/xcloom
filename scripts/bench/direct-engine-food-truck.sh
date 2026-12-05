#!/usr/bin/env bash
# Stage-2 public Apple Food Truck benchmark comparing:
#   native             plain `xcodebuild` (default DerivedData layout)
#   xcloom-xcodebuild  `xcloom build --local --engine xcodebuild` (worktree compilation cache)
#   xcloom             default `xcloom build --local` (`auto -> direct`) + `xcloom hot --local`
#
# Scenarios (each round starts cold with an empty cache and XCLOOM_NO_GLOBAL_CAS=1):
#   A    cold build, empty cache (wt1)
#   B    no-change rebuild (wt1)
#   H    no-change rebuild from another session environment (wt1)
#   C    first build in a brand-new worktree (wt2)
#   D     1-line Swift edit in wt2, full .app rebuild
#   Hot1  first 1-line Swift edit signed .dylib live patch (`xcloom hot --local`, warms hot flags)
#   Hot   steady-state 1-line Swift edit signed .dylib live patch (`xcloom hot --local`)
#
# Usage:
#   bash scripts/bench/direct-engine-food-truck.sh [options]
#
# Options:
#   --root DIR          temporary benchmark root (default: /tmp/xcloom-bench-food-truck-direct)
#   --project DIR       existing local git clone of apple/sample-food-truck (optional)
#   --oss-repo URL      git URL to clone when --project is omitted
#   --oss-commit SHA    pinned commit SHA (default: 3954a769e99f3cc53297d94f2b960ceb2665b3d6)
#   --xcodeproj NAME    .xcodeproj relative path (default: Food Truck.xcodeproj)
#   --scheme NAME       Xcode scheme name (default: Food Truck)
#   --edit-file PATH    Swift file relative to worktree root (default: App/Orders/OrderRow.swift)
#   --xcloom BIN        xcloom release binary (default: ${CARGO_TARGET_DIR:-target}/release/xcloom)
#   --rounds N          number of cold-started rounds (default: 3)
#   --wait-load MAX     require 1-minute host load < MAX before each round (default: 12)
#   --export-dir DIR    export sanitized results-round*.tsv, summary.txt, load.txt
#   --cleanup           delete --root on exit after export completes
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="/tmp/xcloom-bench-food-truck-direct"
PROJECT_DIR=""
OSS_REPO="https://github.com/apple/sample-food-truck"
OSS_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
XCODEPROJ="Food Truck.xcodeproj"
SCHEME="Food Truck"
EDIT_FILE="App/Orders/OrderRow.swift"
XCLOOM_BIN="${CARGO_TARGET_DIR:-target}/release/xcloom"
ROUNDS=3
WAIT_LOAD=12
EXPORT_DIR=""
CLEANUP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --project) PROJECT_DIR="$2"; shift 2 ;;
    --oss-repo) OSS_REPO="$2"; shift 2 ;;
    --oss-commit) OSS_COMMIT="$2"; shift 2 ;;
    --xcodeproj) XCODEPROJ="$2"; shift 2 ;;
    --scheme) SCHEME="$2"; shift 2 ;;
    --edit-file) EDIT_FILE="$2"; shift 2 ;;
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --rounds) ROUNDS="$2"; shift 2 ;;
    --wait-load) WAIT_LOAD="$2"; shift 2 ;;
    --export-dir) EXPORT_DIR="$2"; shift 2 ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$ROOT" in
  /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*) ;;
  *) echo "refusing --root outside a temporary directory: $ROOT" >&2; exit 2 ;;
esac

[ -x "$XCLOOM_BIN" ] || { echo "missing executable xcloom binary: $XCLOOM_BIN" >&2; exit 1; }
XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd -P)/$(basename "$XCLOOM_BIN")"

if command -v colima >/dev/null 2>&1; then
  if colima status >/dev/null 2>&1; then
    echo "refusing to run benchmark while Colima VM is running (stop Colima first)" >&2
    exit 1
  fi
fi

mkdir -p "$ROOT"
ROOT="$(cd "$ROOT" && pwd -P)"
if [ "$CLEANUP" = 1 ]; then
  trap 'rm -rf "$ROOT"' EXIT
fi

FIXTURE="$ROOT/fixture"
LOGDIR="$ROOT/logs"
RESULTS="$ROOT/results.tsv"
DEST="generic/platform=iOS Simulator"
COMMON_SETTINGS=(CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES)

now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
log() { printf '[bench-direct %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

run_git() {
  mkdir -p "$ROOT/git-home"
  env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$ROOT/git-home" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
}

setup_fixture() {
  mkdir -p "$LOGDIR"
  if [ ! -f "$FIXTURE/.bench-ready" ]; then
    rm -rf "$FIXTURE"
    if [ -n "$PROJECT_DIR" ]; then
      [ -d "$PROJECT_DIR/.git" ] || { echo "--project is not a git repo: $PROJECT_DIR" >&2; exit 2; }
      log "cloning local Food Truck repo $PROJECT_DIR -> $FIXTURE"
      run_git clone --quiet --no-hardlinks "$PROJECT_DIR" "$FIXTURE"
      run_git -C "$FIXTURE" checkout --quiet "$OSS_COMMIT"
    else
      log "cloning $OSS_REPO @ $OSS_COMMIT -> $FIXTURE"
      run_git clone --quiet "$OSS_REPO" "$FIXTURE"
      run_git -C "$FIXTURE" checkout --quiet "$OSS_COMMIT"
    fi
    touch "$FIXTURE/.bench-ready"
    echo ".bench-ready" >> "$FIXTURE/.git/info/exclude"
  fi
  /usr/bin/python3 -I - "$ROOT/fallback.xcloom.json" "$XCODEPROJ" "$SCHEME" <<'PY'
import json, sys
out_path, proj, scheme = sys.argv[1:4]
cfg = {
    "name": scheme,
    "project": proj,
    "scheme": scheme,
    "platform": "ios-simulator",
    "build_settings": {},
    "build_only_settings": {
        "CODE_SIGNING_ALLOWED": "NO",
        "ARCHS": "arm64",
        "ONLY_ACTIVE_ARCH": "YES",
    },
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
  log "fixture ready: xcodeproj='$XCODEPROJ' scheme='$SCHEME' commit=$(run_git -C "$FIXTURE" rev-parse --short HEAD)"
}

new_worktree() {
  rm -rf "$1"
  run_git -C "$FIXTURE" worktree prune
  run_git -C "$FIXTURE" worktree add --quiet --detach "$1" HEAD
}

wait_low_load() {
  local label="$1"
  [ -n "$WAIT_LOAD" ] || return 0
  for _ in $(seq 1 120); do
    local l1
    l1=$(uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/')
    if /usr/bin/python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$l1" "$WAIT_LOAD"; then
      return 0
    fi
    log "wait-load ($label): current 1m load $l1 >= $WAIT_LOAD, waiting 5s..."
    sleep 5
  done
  echo "timed out waiting for host load < $WAIT_LOAD before $label (current: $(uptime))" >&2
  exit 1
}

handoff_env() {
  echo "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin AGENT_SESSION_ID=h$RANDOM$RANDOM TERM_SESSION_ID=w9t9p9:$RANDOM"
}

edit_one_line() {
  local wt="$1" marker="$2"
  local target="$wt/$EDIT_FILE"
  [ -f "$target" ] || { echo "missing edit file: $target" >&2; exit 1; }
  printf '\npublic let %s: String = "%s"\n' "$marker" "$marker" >>"$target"
}

run_step() {
  local cfg="$1" wt="$2" label="$3"
  local state="$ROOT/state/$cfg"
  local logf="$LOGDIR/$cfg-$label.log"
  local jsonf="$LOGDIR/$cfg-$label.json"
  mkdir -p "$state/home" "$state/tmp" "$LOGDIR"
  local t0 t1 rc=0
  t0=$(now)

  case "$cfg:$label" in
    native:*)
      (cd "$wt" && env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C ${BENCH_ENV:-} \
        xcodebuild build -project "$XCODEPROJ" -scheme "$SCHEME" -configuration Debug \
        -destination "$DEST" -IDECustomDerivedDataLocation="$state/DerivedData" \
        -packageCachePath "$state/spm-cache" -showBuildTimingSummary \
        "${COMMON_SETTINGS[@]}") >"$logf" 2>&1 || rc=$?
      t1=$(now)
      ;;
    xcloom-xcodebuild:*)
      local blog="$state/last-$(basename "$wt").log"
      rm -f "$blog"
      env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
        XCLOOM_LOCAL_CACHE_DIR="$state/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 XCLOOM_BENCH_LOG="$blog" ${BENCH_ENV:-} \
        "$XCLOOM_BIN" build --local --engine xcodebuild \
        --fallback-config "$ROOT/fallback.xcloom.json" \
        --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --json \
        >"$jsonf" 2>"$logf.stderr" || rc=$?
      t1=$(now)
      if [ -f "$blog" ]; then
        mv "$blog" "$logf"
      else
        local wlog
        wlog=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("xcodebuild_log") or "")' "$jsonf" 2>/dev/null || true)
        if [ -n "$wlog" ] && [ -f "$wlog" ]; then cp "$wlog" "$logf"; else : >"$logf"; fi
      fi
      ;;
    xcloom:Hot1|xcloom:Hot)
      env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
        XCLOOM_LOCAL_CACHE_DIR="$state/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 \
        "$XCLOOM_BIN" hot --local \
        --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --file "$EDIT_FILE" --json \
        >"$jsonf" 2>"$logf.stderr" || rc=$?
      t1=$(now)
      : >"$logf"
      ;;
    xcloom:*)
      env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
        XCLOOM_LOCAL_CACHE_DIR="$state/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 ${BENCH_ENV:-} \
        "$XCLOOM_BIN" build --local \
        --fallback-config "$ROOT/fallback.xcloom.json" \
        --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --json \
        >"$jsonf" 2>"$logf.stderr" || rc=$?
      t1=$(now)
      : >"$logf"
      ;;
    *) echo "unknown step $cfg:$label" >&2; exit 2 ;;
  esac

  local wall
  wall=$(/usr/bin/perl -e "printf '%.2f', $t1 - $t0")

  if [ "$rc" != 0 ]; then
    echo "ERROR: $cfg $label failed with rc=$rc" >&2
    tail -n 30 "$logf.stderr" "$logf" 2>/dev/null >&2 || true
    exit 1
  fi

  if [ "$cfg" = "xcloom" ]; then
    /usr/bin/python3 -I - "$jsonf" "$label" <<'PY'
import json, sys
p, label = sys.argv[1:3]
data = json.load(open(p, encoding="utf-8"))
eng = data.get("engine")
if eng != "direct":
    raise SystemExit(f"ERROR: default xcloom {label} expected engine='direct', got {eng!r} (fallback={data.get('engine_fallback_reason')!r})")
PY
  fi

  local metrics
  if [ "$cfg" = "xcloom" ] && { [ "$label" = "Hot1" ] || [ "$label" = "Hot" ]; }; then
    metrics=$(/usr/bin/python3 -I - "$jsonf" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"1\t1\t0\t1\t{d.get('compile_ms', '-')}/{d.get('link_ms', '-')}/{d.get('sign_ms', '-')}")
PY
)
  else
    metrics=$(/usr/bin/python3 -I "$HERE/fixture/bench_metrics.py" "$cfg" "$logf" "$jsonf")
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cfg" "$label" "$(basename "$wt")" "$wall" "$rc" "$metrics" "$logf" >>"$RESULTS"
  log "$cfg $label: wall=${wall}s rc=$rc $metrics"
}

verify_round1_outputs() {
  local d_json="$LOGDIR/xcloom-D.json"
  local hot_json="$LOGDIR/xcloom-Hot.json"
  local app_path dylib_path
  app_path=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["app_path"])' "$d_json")
  dylib_path=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["dylib_path"])' "$hot_json")

  [ -d "$app_path" ] || { echo "ERROR: missing direct .app at $app_path" >&2; exit 1; }
  [ -f "$dylib_path" ] || { echo "ERROR: missing direct hot .dylib at $dylib_path" >&2; exit 1; }

  codesign --verify --deep --strict "$app_path"
  plutil -lint "$app_path/Info.plist" >/dev/null
  /usr/bin/python3 -I - "$app_path/Food Truck" "xcloomBenchOneLineEditMarker" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
if sys.argv[2].encode() not in data:
    raise SystemExit(f"ERROR: marker {sys.argv[2]} missing from {sys.argv[1]}")
PY

  codesign --verify --strict "$dylib_path"
  local fdesc
  fdesc="$(file "$dylib_path")"
  case "$fdesc" in
    *"Mach-O 64-bit dynamically linked shared library arm64"*) ;;
    *) echo "ERROR: unexpected hot .dylib format: $fdesc" >&2; exit 1 ;;
  esac
  /usr/bin/python3 -I - "$dylib_path" "xcloomBenchHotPatchMarker2" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
if sys.argv[2].encode() not in data:
    raise SystemExit(f"ERROR: marker {sys.argv[2]} missing from {sys.argv[1]}")
PY

  log "round-1 E2E verification PASSED: codesign --deep --strict .app, plutil -lint, D marker, codesign .dylib, arm64 Mach-O, Hot marker"
}

run_config() {
  local cfg="$1"
  local st="$ROOT/state/$cfg" w="$ROOT/wt/$cfg"
  rm -rf "$st" "$w"
  mkdir -p "$st" "$w"

  new_worktree "$w/wt1"
  run_step "$cfg" "$w/wt1" A
  run_step "$cfg" "$w/wt1" B
  BENCH_ENV="$(handoff_env)" run_step "$cfg" "$w/wt1" H

  new_worktree "$w/wt2"
  run_step "$cfg" "$w/wt2" C
  edit_one_line "$w/wt2" "xcloomBenchOneLineEditMarker"
  run_step "$cfg" "$w/wt2" D

  if [ "$cfg" = "xcloom" ]; then
    edit_one_line "$w/wt2" "xcloomBenchHotPatchMarker1"
    run_step "$cfg" "$w/wt2" Hot1
    edit_one_line "$w/wt2" "xcloomBenchHotPatchMarker2"
    run_step "$cfg" "$w/wt2" Hot
  fi
}

render_summary() {
  /usr/bin/python3 -I - "$@" <<'PY'
import csv, statistics, sys

ORDER = ["A", "B", "H", "C", "D", "Hot1", "Hot"]
TITLES = {
    "A":    "A     cold, empty cache (wt1)",
    "B":    "B     no-change rebuild (wt1)",
    "H":    "H     no-change handoff env (wt1)",
    "C":    "C     first build, new worktree (wt2)",
    "D":    "D     1-line edit, full .app (wt2)",
    "Hot1": "Hot1  first 1-line edit .dylib patch",
    "Hot":  "Hot   warm 1-line edit .dylib patch",
}

rounds = [list(csv.DictReader(open(p, encoding="utf-8"), delimiter="\t")) for p in sys.argv[1:]]
configs = []
for r in rounds[0]:
    if r["config"] not in configs:
        configs.append(r["config"])

first = {(r["config"], r["scenario"]): r for r in rounds[0]}
walls = {}
for rows in rounds:
    for r in rows:
        try:
            walls.setdefault((r["config"], r["scenario"]), []).append(float(r["wall_s"]))
        except ValueError:
            pass

scen = [s for s in ORDER if any((c, s) in first for c in configs)]
width = 32
print("\n%-40s" % "scenario" + "".join("%-*s" % (width, c) for c in configs))
for s in scen:
    line = "%-40s" % TITLES.get(s, s)
    for c in configs:
        r = first.get((c, s))
        if not r:
            cell = "-"
        else:
            w = walls.get((c, s), [])
            if len(w) > 1:
                wall = "%.2fs(%.2f-%.2f)" % (statistics.median(w), min(w), max(w))
            else:
                wall = "%.2fs" % float(r["wall_s"])
            if s in ("Hot1", "Hot"):
                cell = "%s (%s ms)" % (wall, r["uncached_s"])
            else:
                cell = "%s %s/%s t=%s" % (wall, r["hits"], r["misses"], r["tasks"])
        line += "%-*s" % (width, cell)
    print(line)

print(
    f"\ncell = median wall (min-max) over {len(rounds)} rounds, cache hits/misses, tasks (t); "
    "Hot1/Hot show compile/link/sign ms"
)
PY
}

export_sanitized_tsv() {
  /usr/bin/python3 -I - "$1" "$2" "$ROOT" <<'PY'
import sys
src, dst, root = sys.argv[1:4]
text = open(src, encoding="utf-8").read().replace(root, "<bench-root>")
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

setup_fixture
TSV_HEADER='config\tscenario\tworktree\twall_s\trc\ttasks\tcacheable\thits\tmisses\tuncached_s\tlog\n'
if [ -n "$EXPORT_DIR" ]; then
  mkdir -p "$EXPORT_DIR"
  : >"$EXPORT_DIR/load.txt"
fi

round_files=()
for i in $(seq 1 "$ROUNDS"); do
  wait_low_load "round-$i-start"
  u_start="$(uptime)"
  log "round $i uptime (start): $u_start"
  [ -n "$EXPORT_DIR" ] && printf 'round-%d-start: %s\n' "$i" "$u_start" >>"$EXPORT_DIR/load.txt"

  printf "$TSV_HEADER" >"$RESULTS"
  for cfg in native xcloom-xcodebuild xcloom; do
    run_config "$cfg"
  done

  if [ "$i" = 1 ]; then
    verify_round1_outputs
  fi

  u_end="$(uptime)"
  log "round $i uptime (end): $u_end"
  [ -n "$EXPORT_DIR" ] && printf 'round-%d-end:   %s\n' "$i" "$u_end" >>"$EXPORT_DIR/load.txt"

  cp "$RESULTS" "$ROOT/results-round$i.tsv"
  round_files+=("$ROOT/results-round$i.tsv")
  if [ -n "$EXPORT_DIR" ]; then
    export_sanitized_tsv "$RESULTS" "$EXPORT_DIR/results-round$i.tsv"
  fi
done

if [ -n "$EXPORT_DIR" ]; then
  render_summary "${round_files[@]}" | tee "$EXPORT_DIR/summary.txt"
else
  render_summary "${round_files[@]}"
fi
