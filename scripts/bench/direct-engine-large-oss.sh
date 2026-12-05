#!/usr/bin/env bash
# Large public open-source iOS app Direct Engine benchmark matrix comparing:
#   native   plain `xcodebuild` (isolated DerivedData + pre-resolved SourcePackages)
#   xcloom   default `xcloom build --local` (`--engine auto`, empty cache, XCLOOM_NO_GLOBAL_CAS=1)
#
# Presets (all public, pinned to exact SHAs):
#   food-truck     apple/sample-food-truck            (direct)
#   icecubes       Dimillian/IceCubesApp              (direct)
#   netnewswire    Ranchero-Software/NetNewsWire      (direct)
#   swiftfin       jellyfin/Swiftfin                  (direct)
#   signal-ios     signalapp/Signal-iOS               (direct)
#   wikipedia-ios  wikimedia/wikipedia-ios            (direct)
#
# Scenarios per round (each round starts cold with an empty compile/CAS cache):
#   A   cold build, empty cache (wt1)
#   B   no-change rebuild (wt1)
#   C   first build in a brand-new worktree (wt2)
#   D   1-line Swift edit in wt2, full .app rebuild
#
# Usage:
#   bash scripts/bench/direct-engine-large-oss.sh [options]
#
# Options:
#   --preset NAME        single preset or `all` (default: all)
#   --root DIR           temporary benchmark root (must be under /tmp, /var/folders, or an external Build dir)
#   --project-root DIR   directory holding local clones of the presets (optional; clones from GitHub if absent)
#   --xcloom BIN         xcloom release binary (default: ${CARGO_TARGET_DIR:-target}/release/xcloom)
#   --rounds N           number of cold-started rounds per preset (default: 3)
#   --wait-load MAX      require 1-minute host load < MAX before each round (default: 15)
#   --export-dir DIR     base dir to export <preset>-direct-engine/{results-round*.tsv,summary.txt,load.txt}
#   --cleanup            delete --root on exit after export completes
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRESET="all"
ROOT="${TMPDIR:-/tmp}/xcloom-bench-large-oss"
PROJECT_ROOT=""
XCLOOM_BIN="${CARGO_TARGET_DIR:-target}/release/xcloom"
ROUNDS=3
WAIT_LOAD=15
EXPORT_DIR=""
CLEANUP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --preset) PRESET="$2"; shift 2 ;;
    --root) ROOT="$2"; shift 2 ;;
    --project-root) PROJECT_ROOT="$2"; shift 2 ;;
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --rounds) ROUNDS="$2"; shift 2 ;;
    --wait-load) WAIT_LOAD="$2"; shift 2 ;;
    --export-dir) EXPORT_DIR="$2"; shift 2 ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '2,31p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$ROOT" in
  /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*|/Volumes/*/Build/*) ;;
  *) echo "refusing --root outside allowed temporary/build roots: $ROOT" >&2; exit 2 ;;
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

DEST="generic/platform=iOS Simulator"
COMMON_SETTINGS=(CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES)

now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
log() { printf '[bench-oss %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

run_git() {
  mkdir -p "$ROOT/git-home"
  env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$ROOT/git-home" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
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

preset_config() {
  EXPORT_SUBDIR="$1"
  case "$1" in
    food-truck)
      OSS_REPO="https://github.com/apple/sample-food-truck"
      OSS_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
      LOCAL_DIR="apple-food-truck"
      CONTAINER_KIND="project"
      CONTAINER_PATH="Food Truck.xcodeproj"
      SCHEME="Food Truck"
      EDIT_FILE="App/Orders/OrderRow.swift"
      EXPECTED_ENGINE="direct"
      HAS_REMOTE_SPM=0
      PREP_CMD=""
      ;;
    icecubes)
      OSS_REPO="https://github.com/Dimillian/IceCubesApp"
      OSS_COMMIT="98098b9c4b5928f89f338203193c2bf40ab7f38c"
      LOCAL_DIR="icecubes"
      CONTAINER_KIND="project"
      CONTAINER_PATH="IceCubesApp.xcodeproj"
      SCHEME="IceCubesApp"
      EDIT_FILE="IceCubesApp/App/Main/IceCubesApp.swift"
      EXPECTED_ENGINE="direct"
      HAS_REMOTE_SPM=1
      PREP_CMD="cp IceCubesApp.xcconfig.template IceCubesApp.xcconfig"
      ;;
    netnewswire)
      OSS_REPO="https://github.com/Ranchero-Software/NetNewsWire"
      OSS_COMMIT="cf07204cce7f1c5371140eb314a01bec6b840965"
      LOCAL_DIR="netnewswire"
      CONTAINER_KIND="project"
      CONTAINER_PATH="NetNewsWire.xcodeproj"
      SCHEME="NetNewsWire-iOS"
      EDIT_FILE="iOS/AppDelegate.swift"
      EXPECTED_ENGINE="direct"
      HAS_REMOTE_SPM=1
      PREP_CMD='PROJECT_DIR="$PWD" ./buildscripts/updateSecrets.sh'
      ;;
    swiftfin)
      OSS_REPO="https://github.com/jellyfin/Swiftfin"
      OSS_COMMIT="5d48ca973c9e4891a416096c72b06a01dc6f3078"
      LOCAL_DIR="swiftfin"
      CONTAINER_KIND="project"
      CONTAINER_PATH="Swiftfin.xcodeproj"
      SCHEME="Swiftfin"
      EDIT_FILE="Swiftfin/App/SwiftfinApp.swift"
      EXPECTED_ENGINE="direct"
      HAS_REMOTE_SPM=1
      PREP_CMD=""
      ;;
    signal-ios)
      OSS_REPO="https://github.com/signalapp/Signal-iOS"
      OSS_COMMIT="a690a26d2cfe1bc15f99d73d2ef2054d41ba5e45"
      LOCAL_DIR="signal-ios"
      CONTAINER_KIND="workspace"
      CONTAINER_PATH="Signal.xcworkspace"
      SCHEME="Signal"
      EDIT_FILE="Signal/Calls/CallStrings.swift"
      EXPECTED_ENGINE="direct"
      HAS_REMOTE_SPM=1
      PREP_CMD=""
      ;;
    wikipedia-ios)
      OSS_REPO="https://github.com/wikimedia/wikipedia-ios"
      OSS_COMMIT="11a763dea0c88c140ff8888772aa87ce6fa00c40"
      LOCAL_DIR="wikipedia-ios"
      CONTAINER_KIND="project"
      CONTAINER_PATH="Wikipedia.xcodeproj"
      SCHEME="Wikipedia"
      EDIT_FILE="Wikipedia/Code/AppDelegate.swift"
      EXPECTED_ENGINE="direct"
      HAS_REMOTE_SPM=1
      PREP_CMD="bash scripts/setup_bundle_id ci"
      ;;
    *)
      echo "unknown preset: $1" >&2
      exit 2
      ;;
  esac
}

run_preset() {
  local preset="$1"
  preset_config "$preset"

  local pdir="$ROOT/presets/$preset"
  local fixture="$pdir/fixture"
  local logdir="$pdir/logs"
  local results="$pdir/results.tsv"
  local shared_sp="$pdir/shared-source-packages"
  mkdir -p "$pdir" "$logdir"

  if [ ! -f "$fixture/.bench-ready" ]; then
    rm -rf "$fixture"
    if [ -n "$PROJECT_ROOT" ] && [ -d "$PROJECT_ROOT/$LOCAL_DIR/.git" ]; then
      log "[$preset] cloning local repo $PROJECT_ROOT/$LOCAL_DIR @ $OSS_COMMIT"
      run_git clone --quiet --no-hardlinks "$PROJECT_ROOT/$LOCAL_DIR" "$fixture"
      run_git -C "$fixture" checkout --quiet "$OSS_COMMIT"
    else
      log "[$preset] cloning $OSS_REPO @ $OSS_COMMIT"
      run_git clone --quiet "$OSS_REPO" "$fixture"
      run_git -C "$fixture" checkout --quiet "$OSS_COMMIT"
    fi
    touch "$fixture/.bench-ready"
    echo ".bench-ready" >> "$fixture/.git/info/exclude"
  fi

  /usr/bin/python3 -I - "$pdir/fallback.xcloom.json" "$CONTAINER_KIND" "$CONTAINER_PATH" "$SCHEME" <<'PY'
import json, sys
out_path, kind, path, scheme = sys.argv[1:5]
cfg = {
    "name": scheme,
    kind: path,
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

  new_wt() {
    local dst="$1"
    rm -rf "$dst"
    run_git -C "$fixture" worktree prune
    run_git -C "$fixture" worktree add --quiet --detach "$dst" HEAD
    if [ -n "$PREP_CMD" ]; then
      (cd "$dst" && env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin" HOME="$pdir/prep-home" TMPDIR="$pdir/prep-tmp" /bin/bash -c "$PREP_CMD") >/dev/null 2>&1
    fi
  }
  mkdir -p "$pdir/prep-home" "$pdir/prep-tmp"

  if [ "$HAS_REMOTE_SPM" = 1 ] && [ ! -d "$shared_sp/checkouts" ]; then
    log "[$preset] pre-resolving remote SwiftPM dependencies outside timed rounds..."
    rm -rf "$shared_sp" "$pdir/sp-resolve-wt" "$pdir/sp-resolve-dd" "$pdir/sp-resolve-home" "$pdir/sp-resolve-tmp"
    mkdir -p "$pdir/sp-resolve-home" "$pdir/sp-resolve-tmp"
    new_wt "$pdir/sp-resolve-wt"
    local cflag="-project"
    [ "$CONTAINER_KIND" = "workspace" ] && cflag="-workspace"
    (cd "$pdir/sp-resolve-wt" && env -i HOME="$pdir/sp-resolve-home" TMPDIR="$pdir/sp-resolve-tmp" \
      PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
      xcodebuild -resolvePackageDependencies "$cflag" "$CONTAINER_PATH" -scheme "$SCHEME" \
      -IDECustomDerivedDataLocation="$pdir/sp-resolve-dd" \
      -clonedSourcePackagesDirPath "$shared_sp") >"$logdir/resolve-spm.log" 2>&1
    rm -rf "$pdir/sp-resolve-wt" "$pdir/sp-resolve-dd"
    run_git -C "$fixture" worktree prune
    log "[$preset] SourcePackages ready ($(find "$shared_sp/checkouts" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | wc -l | tr -d ' ') checkouts)"
  fi

  edit_one_line() {
    local wt="$1" marker="$2"
    local target="$wt/$EDIT_FILE"
    [ -f "$target" ] || { echo "missing edit file: $target" >&2; exit 1; }
    printf '\npublic enum %s { public static let tag: String = "%s" }\n' "$marker" "$marker" >>"$target"
  }

  run_step() {
    local cfg="$1" wt="$2" label="$3"
    local state="$pdir/state/$cfg"
    local logf="$logdir/$cfg-$label.log"
    local jsonf="$logdir/$cfg-$label.json"
    mkdir -p "$state/home" "$state/tmp" "$logdir"
    local cflag="-project"
    [ "$CONTAINER_KIND" = "workspace" ] && cflag="-workspace"
    local t0 t1 rc=0
    t0=$(now)

    case "$cfg" in
      native)
        local sp_args=()
        if [ "$HAS_REMOTE_SPM" = 1 ]; then
          sp_args=(-clonedSourcePackagesDirPath "$state/SourcePackages" -disableAutomaticPackageResolution)
        fi
        (cd "$wt" && env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
          xcodebuild build "$cflag" "$CONTAINER_PATH" -scheme "$SCHEME" -configuration Debug \
          -destination "$DEST" -IDECustomDerivedDataLocation="$state/DerivedData" \
          -packageCachePath "$state/spm-cache" \
          -skipMacroValidation -skipPackagePluginValidation \
          ${sp_args[@]+"${sp_args[@]}"} -showBuildTimingSummary \
          "${COMMON_SETTINGS[@]}") >"$logf" 2>&1 || rc=$?
        t1=$(now)
        ;;
      xcloom)
        local sp_args=()
        if [ "$HAS_REMOTE_SPM" = 1 ]; then
          sp_args=(--cloned-source-packages-dir "$state/SourcePackages")
        fi
        env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
          XCLOOM_LOCAL_CACHE_DIR="$state/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 \
          "$XCLOOM_BIN" build --local --engine auto \
          ${sp_args[@]+"${sp_args[@]}"} \
          --fallback-config "$pdir/fallback.xcloom.json" \
          --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --json \
          >"$jsonf" 2>"$logf.stderr" || rc=$?
        t1=$(now)
        local wlog
        wlog=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("xcodebuild_log") or "")' "$jsonf" 2>/dev/null || true)
        if [ -n "$wlog" ] && [ -f "$wlog" ]; then cp "$wlog" "$logf"; else : >"$logf"; fi
        ;;
    esac

    local wall
    wall=$(/usr/bin/perl -e "printf '%.2f', $t1 - $t0")

    if [ "$rc" != 0 ]; then
      echo "ERROR [$preset]: $cfg $label failed with rc=$rc" >&2
      tail -n 40 "$logf.stderr" "$logf" "$jsonf" 2>/dev/null >&2 || true
      exit 1
    fi

    local eng="xcodebuild" fb="-"
    if [ "$cfg" = "xcloom" ]; then
      local check_out
      check_out=$(/usr/bin/python3 -I - "$jsonf" "$label" "$EXPECTED_ENGINE" <<'PY'
import json, sys
p, label, exp = sys.argv[1:4]
data = json.load(open(p, encoding="utf-8"))
eng = data.get("engine") or ""
fb = data.get("engine_fallback_reason") or "-"
if eng != exp:
    raise SystemExit(f"ERROR: xcloom {label} expected engine={exp!r}, got {eng!r} (fallback={fb!r})")
if exp != "direct" and fb == "-":
    raise SystemExit(f"ERROR: xcloom {label} fallback expected non-empty engine_fallback_reason")
print(f"{eng}\t{fb}")
PY
)
      eng="$(printf '%s' "$check_out" | cut -f1)"
      fb="$(printf '%s' "$check_out" | cut -f2-)"
    fi

    local metrics
    metrics=$(/usr/bin/python3 -I - "$HERE/fixture/bench_metrics.py" "$cfg" "$logf" "$jsonf" <<'PY'
import json, subprocess, sys
script, cfg, logf, jsonf = sys.argv[1:5]
if cfg == "xcloom":
    try:
        d = json.load(open(jsonf, encoding="utf-8"))
        if d.get("engine") == "direct":
            hits = int(d.get("cas_hits", d.get("cache_hits", 0)))
            misses = int(d.get("cas_misses", d.get("cache_misses", 0)))
            tot = hits + misses
            print(f"{tot}\t{tot}\t{hits}\t{misses}\t-")
            raise SystemExit(0)
    except Exception:
        pass
out = subprocess.check_output([sys.executable, "-I", script, cfg, logf, jsonf], text=True).strip()
print(out)
PY
)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$cfg" "$label" "$(basename "$wt")" "$wall" "$rc" "$eng" "$metrics" "$fb" "$logf" >>"$results"
    log "[$preset] $cfg $label: wall=${wall}s engine=$eng $metrics fb=$fb"
  }

  verify_round1() {
    local d_json="$logdir/xcloom-D.json"
    local app_path
    app_path=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("app_path") or "")' "$d_json")
    [ -d "$app_path" ] || { echo "ERROR [$preset]: missing .app at $app_path" >&2; exit 1; }
    plutil -lint "$app_path/Info.plist" >/dev/null
    local exec_name
    exec_name=$(/usr/bin/python3 -I -c 'import plistlib,sys; print(plistlib.load(open(sys.argv[1],"rb"))["CFBundleExecutable"])' "$app_path/Info.plist")
    if [ "$EXPECTED_ENGINE" = "direct" ]; then
      codesign --verify --deep --strict "$app_path"
      /usr/bin/python3 -I - "$app_path/$exec_name" "xcloomBenchOneLineEditMarker" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
if sys.argv[2].encode() not in data:
    raise SystemExit(f"ERROR: marker {sys.argv[2]} missing from {sys.argv[1]}")
PY
      log "[$preset] round-1 E2E verification PASSED: codesign --deep --strict, plutil -lint, D marker in $exec_name"
    else
      log "[$preset] round-1 fallback verification PASSED: plutil -lint on $app_path (fallback engine=$EXPECTED_ENGINE)"
    fi
  }

  run_config() {
    local cfg="$1"
    local st="$pdir/state/$cfg" w="$pdir/wt/$cfg"
    rm -rf "$st" "$w"
    mkdir -p "$st" "$w"
    if [ "$HAS_REMOTE_SPM" = 1 ]; then
      /bin/cp -c -R "$shared_sp" "$st/SourcePackages"
    fi
    new_wt "$w/wt1"
    run_step "$cfg" "$w/wt1" A
    run_step "$cfg" "$w/wt1" B
    new_wt "$w/wt2"
    run_step "$cfg" "$w/wt2" C
    edit_one_line "$w/wt2" "xcloomBenchOneLineEditMarker"
    run_step "$cfg" "$w/wt2" D
  }

  local exp_sub=""
  if [ -n "$EXPORT_DIR" ]; then
    exp_sub="$EXPORT_DIR/$EXPORT_SUBDIR"
    mkdir -p "$exp_sub"
    : >"$exp_sub/load.txt"
  fi

  local tsv_header='config\tscenario\tworktree\twall_s\trc\tengine\ttasks\tcacheable\thits\tmisses\tuncached_s\tfallback_reason\tlog\n'
  local round_files=()
  for i in $(seq 1 "$ROUNDS"); do
    wait_low_load "$preset-round-$i-start"
    local u_start u_end
    u_start="$(uptime)"
    log "[$preset] round $i uptime (start): $u_start"
    [ -n "$exp_sub" ] && printf 'round-%d-start: %s\n' "$i" "$u_start" >>"$exp_sub/load.txt"

    printf "$tsv_header" >"$results"
    for cfg in native xcloom; do
      run_config "$cfg"
    done

    if [ "$i" = 1 ]; then
      verify_round1
    fi

    u_end="$(uptime)"
    log "[$preset] round $i uptime (end): $u_end"
    [ -n "$exp_sub" ] && printf 'round-%d-end:   %s\n' "$i" "$u_end" >>"$exp_sub/load.txt"

    cp "$results" "$pdir/results-round$i.tsv"
    round_files+=("$pdir/results-round$i.tsv")
    if [ -n "$exp_sub" ]; then
      /usr/bin/python3 -I - "$results" "$exp_sub/results-round$i.tsv" "$ROOT" <<'PY'
import sys
src, dst, root = sys.argv[1:4]
text = open(src, encoding="utf-8").read().replace(root, "<bench-root>")
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
    fi
  done

  local summary_txt
  summary_txt=$(/usr/bin/python3 -I - "$preset" "$OSS_REPO" "$OSS_COMMIT" "$SCHEME" "${round_files[@]}" <<'PY'
import csv, statistics, sys

preset, repo, sha, scheme = sys.argv[1:5]
paths = sys.argv[5:]
ORDER = ["A", "B", "C", "D"]
TITLES = {
    "A": "A  cold, empty cache (wt1)",
    "B": "B  no-change rebuild (wt1)",
    "C": "C  first build, new worktree (wt2)",
    "D": "D  1-line edit, full .app (wt2)",
}
rounds = [list(csv.DictReader(open(p, encoding="utf-8"), delimiter="\t")) for p in paths]
configs = ["native", "xcloom"]
first = {(r["config"], r["scenario"]): r for r in rounds[0]}
walls = {}
for rows in rounds:
    for r in rows:
        walls.setdefault((r["config"], r["scenario"]), []).append(float(r["wall_s"]))

eng = first.get(("xcloom", "A"), {}).get("engine", "-")
fb = first.get(("xcloom", "A"), {}).get("fallback_reason", "-")
print(f"# {preset} ({repo} @ {sha[:12]}, scheme={scheme})")
print(f"xcloom_engine={eng}  fallback_reason={fb}")
print("%-38s%-34s%-34s" % ("scenario", "native", "xcloom"))
for s in ORDER:
    line = "%-38s" % TITLES[s]
    for c in configs:
        r = first.get((c, s))
        w = walls.get((c, s), [])
        if not r or not w:
            cell = "-"
        else:
            if len(w) > 1:
                wall = "%.2fs(%.2f-%.2f)" % (statistics.median(w), min(w), max(w))
            else:
                wall = "%.2fs" % w[0]
            cell = "%s %s/%s t=%s" % (wall, r["hits"], r["misses"], r["tasks"])
        line += "%-34s" % cell
    print(line)
print(f"\ncell = median wall (min-max) over {len(rounds)} cold-started rounds, cache hits/misses, tasks (t)")
PY
)
  printf '%s\n' "$summary_txt"
  if [ -n "$exp_sub" ]; then
    printf '%s\n' "$summary_txt" >"$exp_sub/summary.txt"
  fi
}

if [ "$PRESET" = "all" ]; then
  PRESETS=(food-truck icecubes netnewswire swiftfin signal-ios wikipedia-ios)
else
  PRESETS=("$PRESET")
fi

for p in "${PRESETS[@]}"; do
  run_preset "$p"
done
