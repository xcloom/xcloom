#!/usr/bin/env bash
# Same-batch 3-round public open-source iOS 1-line Swift function-body edit benchmark comparing:
#   native      plain `xcodebuild build` incremental rebuild (isolated DerivedData, full .app output)
#   xcloom-hot  `xcloom hot --local` signed incremental `.dylib` live patch (after one Direct build)
#
# Both sides apply the exact same 1-line string-literal body edit in the exact same Swift file,
# within the same round and machine load window, with output binary verification on both sides:
#   - `native`: verifies the edited string marker is embedded in the rebuilt `.app` executable
#   - `xcloom-hot`: verifies `requires_full_rebuild == false`, `codesign --verify --strict` on the
#     produced `.dylib`, and that the edited string marker is embedded in the `.dylib`
#
# Presets (public GitHub repos, pinned SHAs):
#   signal-ios  signalapp/Signal-iOS  @ a690a26d2cfe  (Signal/Calls/CallStrings.swift)
#   icecubes    Dimillian/IceCubesApp @ 98098b9c4b59  (IceCubesApp/App/Main/IceCubesApp.swift)
#
# Usage:
#   bash scripts/bench/hot-patch-large-oss.sh [options]
#
# Options:
#   --preset NAME            signal-ios | icecubes (default: signal-ios)
#   --root DIR               temporary benchmark root (under /tmp, /var/folders, or /Volumes/*/Build/*)
#   --project-root DIR       optional directory holding local git clones (signal-ios/, icecubes/)
#   --source-packages DIR    optional pre-resolved SourcePackages directory (APFS-cloned per round)
#   --xcloom BIN             xcloom release binary (default: ${CARGO_TARGET_DIR:-target}/release/xcloom)
#   --rounds N               number of cold-started rounds (default: 3)
#   --wait-load MAX          require 1-minute host load < MAX before each round (default: 15)
#   --export-dir DIR         directory to write sanitized results-round*.tsv, summary.txt, load.txt
#   --cleanup                delete --root on exit after export completes
set -euo pipefail

PRESET="signal-ios"
ROOT="/tmp/xcloom-bench-hot-patch"
PROJECT_ROOT=""
SOURCE_PACKAGES_OVERRIDE=""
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
    --source-packages) SOURCE_PACKAGES_OVERRIDE="$2"; shift 2 ;;
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --rounds) ROUNDS="$2"; shift 2 ;;
    --wait-load) WAIT_LOAD="$2"; shift 2 ;;
    --export-dir) EXPORT_DIR="$2"; shift 2 ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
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
log() { printf '[bench-hot %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

run_git() {
  mkdir -p "$ROOT/git-home"
  env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$ROOT/git-home" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
}

wait_low_load() {
  local label="$1"
  [ -n "$WAIT_LOAD" ] || return 0
  for _ in $(seq 1 240); do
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

case "$PRESET" in
  signal-ios)
    OSS_REPO="https://github.com/signalapp/Signal-iOS"
    OSS_COMMIT="a690a26d2cfe1bc15f99d73d2ef2054d41ba5e45"
    LOCAL_DIR="signal-ios"
    CONTAINER_KIND="workspace"
    CONTAINER_PATH="Signal.xcworkspace"
    SCHEME="Signal"
    APP_NAME="Signal.app"
    EDIT_FILE="Signal/Calls/CallStrings.swift"
    EDIT_OLD="SAFETY_NUMBER_CHANGED_CONFIRM_CALL_ACTION"
    PREP_CMD=""
    ;;
  icecubes)
    OSS_REPO="https://github.com/Dimillian/IceCubesApp"
    OSS_COMMIT="98098b9c4b5928f89f338203193c2bf40ab7f38c"
    LOCAL_DIR="icecubes"
    CONTAINER_KIND="project"
    CONTAINER_PATH="IceCubesApp.xcodeproj"
    SCHEME="IceCubesApp"
    APP_NAME="IceCubesApp.app"
    EDIT_FILE="IceCubesApp/App/Main/IceCubesApp.swift"
    EDIT_OLD="appl_JXmiRckOzXXTsHKitQiicXCvMQi"
    PREP_CMD="cp IceCubesApp.xcconfig.template IceCubesApp.xcconfig"
    ;;
  *)
    echo "unknown preset: $PRESET (supported: signal-ios, icecubes)" >&2
    exit 2
    ;;
esac

PDIR="$ROOT/$PRESET"
FIXTURE="$PDIR/fixture"
LOGDIR="$PDIR/logs"
SHARED_SP="$PDIR/shared-source-packages"
mkdir -p "$PDIR" "$LOGDIR" "$PDIR/prep-home" "$PDIR/prep-tmp"

if [ ! -f "$FIXTURE/.bench-ready" ]; then
  rm -rf "$FIXTURE"
  if [ -n "$PROJECT_ROOT" ] && [ -d "$PROJECT_ROOT/$LOCAL_DIR/.git" ]; then
    log "[$PRESET] cloning local repo $PROJECT_ROOT/$LOCAL_DIR @ $OSS_COMMIT"
    run_git clone --quiet --no-hardlinks "$PROJECT_ROOT/$LOCAL_DIR" "$FIXTURE"
    run_git -C "$FIXTURE" checkout --quiet "$OSS_COMMIT"
  else
    log "[$PRESET] cloning $OSS_REPO @ $OSS_COMMIT"
    run_git clone --quiet "$OSS_REPO" "$FIXTURE"
    run_git -C "$FIXTURE" checkout --quiet "$OSS_COMMIT"
  fi
  touch "$FIXTURE/.bench-ready"
  echo ".bench-ready" >> "$FIXTURE/.git/info/exclude"
fi

/usr/bin/python3 -I - "$PDIR/fallback.xcloom.json" "$CONTAINER_KIND" "$CONTAINER_PATH" "$SCHEME" <<'PY'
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
  run_git -C "$FIXTURE" worktree prune
  run_git -C "$FIXTURE" worktree add --quiet --detach "$dst" HEAD
  if [ -n "$PREP_CMD" ]; then
    (cd "$dst" && env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin" HOME="$PDIR/prep-home" TMPDIR="$PDIR/prep-tmp" /bin/bash -c "$PREP_CMD") >/dev/null 2>&1
  fi
}

if [ ! -d "$SHARED_SP/checkouts" ]; then
  rm -rf "$SHARED_SP"
  if [ -n "$SOURCE_PACKAGES_OVERRIDE" ] && [ -d "$SOURCE_PACKAGES_OVERRIDE/checkouts" ]; then
    log "[$PRESET] APFS-cloning pre-resolved SourcePackages from $SOURCE_PACKAGES_OVERRIDE"
    /bin/cp -c -R "$SOURCE_PACKAGES_OVERRIDE" "$SHARED_SP"
  else
    log "[$PRESET] resolving remote SwiftPM dependencies outside timed rounds..."
    rm -rf "$PDIR/sp-resolve-wt" "$PDIR/sp-resolve-dd" "$PDIR/sp-resolve-home" "$PDIR/sp-resolve-tmp"
    mkdir -p "$PDIR/sp-resolve-home" "$PDIR/sp-resolve-tmp"
    new_wt "$PDIR/sp-resolve-wt"
    cflag="-project"
    [ "$CONTAINER_KIND" = "workspace" ] && cflag="-workspace"
    (cd "$PDIR/sp-resolve-wt" && env -i HOME="$PDIR/sp-resolve-home" TMPDIR="$PDIR/sp-resolve-tmp" \
      PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
      xcodebuild -resolvePackageDependencies "$cflag" "$CONTAINER_PATH" -scheme "$SCHEME" \
      -IDECustomDerivedDataLocation="$PDIR/sp-resolve-dd" \
      -clonedSourcePackagesDirPath "$SHARED_SP") >"$LOGDIR/resolve-spm.log" 2>&1
    rm -rf "$PDIR/sp-resolve-wt" "$PDIR/sp-resolve-dd"
    run_git -C "$FIXTURE" worktree prune
  fi
fi

replace_literal() {
  local file="$1" old="$2" new="$3"
  /usr/bin/python3 -I - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
if old not in text:
    raise SystemExit(f"expected literal {old!r} in {path}")
open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
PY
}

verify_marker_in_binary() {
  local bin_path="$1" marker="$2"
  /usr/bin/python3 -I - "$bin_path" "$marker" <<'PY'
import os, sys
p, marker = sys.argv[1:3]
candidates = [p]
dbg = f"{p}.debug.dylib"
if os.path.isfile(dbg):
    candidates.append(dbg)
needle = marker.encode("utf-8")
for c in candidates:
    if needle in open(c, "rb").read():
        print(os.path.getsize(c))
        raise SystemExit(0)
raise SystemExit(f"ERROR: edited marker {marker!r} missing from {candidates}")
PY
}

cflag="-project"
[ "$CONTAINER_KIND" = "workspace" ] && cflag="-workspace"

if [ -n "$EXPORT_DIR" ]; then
  mkdir -p "$EXPORT_DIR"
  : >"$EXPORT_DIR/load.txt"
fi

TSV_HEADER='config\tscenario\twall_s\trc\tcompile_ms\tlink_ms\tsign_ms\tartifact_bytes\tverified\tload_1m\n'
rtsv="$PDIR/results.tsv"
printf "$TSV_HEADER" >"$rtsv"

get_load_1m() {
  uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/'
}

# ---- 1. One-time cold setup for both sides (outside steady-state 1-line edit rounds) ----
nst="$PDIR/state/native"
nwt="$PDIR/wt/native"
rm -rf "$nst" "$nwt"
mkdir -p "$nst/home" "$nst/tmp"
/bin/cp -c -R "$SHARED_SP" "$nst/SourcePackages"
new_wt "$nwt"

wait_low_load "$PRESET-setup-native"
u_start="$(uptime)"
log "[$PRESET] setup start: $u_start"
[ -n "$EXPORT_DIR" ] && printf 'setup-start: %s\n' "$u_start" >>"$EXPORT_DIR/load.txt"

log "[$PRESET] native ColdSetup..."
t0=$(now)
(cd "$nwt" && env -i HOME="$nst/home" TMPDIR="$nst/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
  xcodebuild build "$cflag" "$CONTAINER_PATH" -scheme "$SCHEME" -configuration Debug \
  -destination "$DEST" -IDECustomDerivedDataLocation="$nst/DerivedData" \
  -packageCachePath "$nst/spm-cache" \
  -clonedSourcePackagesDirPath "$nst/SourcePackages" -disableAutomaticPackageResolution \
  -skipMacroValidation -skipPackagePluginValidation \
  "${COMMON_SETTINGS[@]}") >"$LOGDIR/native-cold.log" 2>&1
t1=$(now)
ncold=$(/usr/bin/perl -e "printf '%.2f', $t1 - $t0")
napp="$(find "$nst/DerivedData" -maxdepth 5 -name "$APP_NAME" -type d | head -n 1)"
[ -n "$napp" ] && [ -d "$napp" ] || { echo "ERROR: could not find $APP_NAME under $nst/DerivedData" >&2; exit 1; }
nexec="$(/usr/bin/python3 -I -c 'import plistlib,sys; print(plistlib.load(open(sys.argv[1],"rb"))["CFBundleExecutable"])' "$napp/Info.plist")"
printf 'native\tColdSetup\t%s\t0\t-\t-\t-\t0\tok\t%s\n' "$ncold" "$(get_load_1m)" >>"$rtsv"
log "[$PRESET] native ColdSetup: ${ncold}s (app=$napp)"

xst="$PDIR/state/xcloom"
xwt="$PDIR/wt/xcloom"
rm -rf "$xst" "$xwt"
mkdir -p "$xst/home" "$xst/tmp"
/bin/cp -c -R "$SHARED_SP" "$xst/SourcePackages"
new_wt "$xwt"

log "[$PRESET] xcloom direct ColdSetup..."
t0=$(now)
env -i HOME="$xst/home" TMPDIR="$xst/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 DO_NOT_TRACK=1 \
  XCLOOM_LOCAL_CACHE_DIR="$xst/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 \
  "$XCLOOM_BIN" build --local --engine direct \
  --cloned-source-packages-dir "$xst/SourcePackages" \
  --fallback-config "$PDIR/fallback.xcloom.json" \
  --repo "$xwt" --scheme "$SCHEME" --platform ios-simulator --json \
  >"$LOGDIR/xcloom-cold.json" 2>"$LOGDIR/xcloom-cold.stderr"
t1=$(now)
xcold=$(/usr/bin/perl -e "printf '%.2f', $t1 - $t0")
printf 'xcloom-hot\tColdSetup\t%s\t0\t-\t-\t-\t0\tok\t%s\n' "$xcold" "$(get_load_1m)" >>"$rtsv"
log "[$PRESET] xcloom ColdSetup: ${xcold}s"

# ---- 2. Interleaved 1-line function-body edits (round 0 = first-patch warmup, rounds 1..ROUNDS = steady-state) ----
prev_marker="$EDIT_OLD"
ROUND_FILES=()
for round in $(seq 0 "$ROUNDS"); do
  wait_low_load "$PRESET-round-$round"
  u_r="$(uptime)"
  [ -n "$EXPORT_DIR" ] && printf 'round-%d-start: %s\n' "$round" "$u_r" >>"$EXPORT_DIR/load.txt"

  marker="${EDIT_OLD}_HOTBENCH_R${round}"
  replace_literal "$nwt/$EDIT_FILE" "$prev_marker" "$marker"
  replace_literal "$xwt/$EDIT_FILE" "$prev_marker" "$marker"
  prev_marker="$marker"

  if [ "$round" = 0 ]; then
    n_scen="EditFirst"
    x_scen="HotFirst"
  else
    n_scen="Edit"
    x_scen="Hot"
  fi

  # Native plain xcodebuild 1-line edit
  l_n="$(get_load_1m)"
  t0=$(now)
  (cd "$nwt" && env -i HOME="$nst/home" TMPDIR="$nst/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
    xcodebuild build "$cflag" "$CONTAINER_PATH" -scheme "$SCHEME" -configuration Debug \
    -destination "$DEST" -IDECustomDerivedDataLocation="$nst/DerivedData" \
    -packageCachePath "$nst/spm-cache" \
    -clonedSourcePackagesDirPath "$nst/SourcePackages" -disableAutomaticPackageResolution \
    -skipMacroValidation -skipPackagePluginValidation \
    "${COMMON_SETTINGS[@]}") >"$LOGDIR/native-r${round}.log" 2>&1
  t1=$(now)
  ne=$(/usr/bin/perl -e "printf '%.2f', $t1 - $t0")
  nbytes="$(verify_marker_in_binary "$napp/$nexec" "$marker")"

  # XCLoom hot signed .dylib patch (immediately interleaved right after native!)
  l_x="$(get_load_1m)"
  t0=$(now)
  env -i HOME="$xst/home" TMPDIR="$xst/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 DO_NOT_TRACK=1 \
    XCLOOM_LOCAL_CACHE_DIR="$xst/xcloom-cache" XCLOOM_NO_GLOBAL_CAS=1 \
    "$XCLOOM_BIN" hot --local --repo "$xwt" --scheme "$SCHEME" --platform ios-simulator --file "$EDIT_FILE" --json \
    >"$LOGDIR/xcloom-r${round}.json" 2>"$LOGDIR/xcloom-r${round}.stderr"
  t1=$(now)
  hw=$(/usr/bin/perl -e "printf '%.2f', $t1 - $t0")
  read -r hc hl hs hb hp < <(/usr/bin/python3 -I - "$LOGDIR/xcloom-r${round}.json" <<'PY'
import json, sys
j = json.load(open(sys.argv[1], encoding="utf-8"))
if j.get("requires_full_rebuild"):
    raise SystemExit(f"ERROR: hot required full rebuild: {j.get('rebuild_reason')}")
if not j.get("dylib_path") or int(j.get("dylib_bytes", 0)) <= 0:
    raise SystemExit(f"ERROR: hot produced no dylib: {j}")
print(j["compile_ms"], j["link_ms"], j["sign_ms"], j["dylib_bytes"], j["dylib_path"])
PY
  )
  codesign --verify --strict "$hp"
  verify_marker_in_binary "$hp" "$marker" >/dev/null

  round_tsv="$PDIR/results-round${round}.tsv"
  printf "$TSV_HEADER" >"$round_tsv"
  printf 'native\t%s\t%s\t0\t-\t-\t-\t%s\tok\t%s\n' "$n_scen" "$ne" "$nbytes" "$l_n" | tee -a "$rtsv" >>"$round_tsv"
  printf 'xcloom-hot\t%s\t%s\t0\t%s\t%s\t%s\t%s\tok\t%s\n' "$x_scen" "$hw" "$hc" "$hl" "$hs" "$hb" "$l_x" | tee -a "$rtsv" >>"$round_tsv"
  log "[$PRESET r$round] native $n_scen=${ne}s (load $l_n) vs xcloom $x_scen=${hw}s (compile=${hc}ms link=${hl}ms sign=${hs}ms, load $l_x) [verified]"

  u_end="$(uptime)"
  [ -n "$EXPORT_DIR" ] && printf 'round-%d-end:   %s\n' "$round" "$u_end" >>"$EXPORT_DIR/load.txt"
  ROUND_FILES+=("$round_tsv")
  if [ -n "$EXPORT_DIR" ]; then
    cp "$round_tsv" "$EXPORT_DIR/results-round${round}.tsv"
  fi
done
if [ -n "$EXPORT_DIR" ]; then
  cp "$rtsv" "$EXPORT_DIR/results-all.tsv"
fi

SUMMARY_TXT=$(/usr/bin/python3 -I - "$PRESET" "$OSS_REPO" "$OSS_COMMIT" "$SCHEME" "$EDIT_FILE" "$ROUNDS" "$rtsv" <<'PY'
import csv, statistics, sys

preset, repo, sha, scheme, edit_file, rounds_n, path = sys.argv[1:8]
rows = list(csv.DictReader(open(path, encoding="utf-8"), delimiter="\t"))

walls = {}
details = {}
for r in rows:
    k = (r["config"], r["scenario"])
    walls.setdefault(k, []).append(float(r["wall_s"]))
    if r["compile_ms"] != "-":
        details.setdefault(k, []).append((int(r["compile_ms"]), int(r["link_ms"]), int(r["sign_ms"]), int(r["artifact_bytes"])))

def fmt(k):
    w = walls.get(k, [])
    if not w:
        return "-"
    med = statistics.median(w)
    if len(w) == 1:
        return f"{med:.2f}s"
    return f"{med:.2f}s ({min(w):.2f}-{max(w):.2f}s)"

e_vals = walls[("native", "Edit")]
e_med = statistics.median(e_vals)
e_spread_pct = ((max(e_vals) - min(e_vals)) / e_med * 100.0) if e_med > 0 else 0.0
h_vals = walls[("xcloom-hot", "Hot")]
h_med = statistics.median(h_vals)
h_rows = sorted(zip(h_vals, details[("xcloom-hot", "Hot")]), key=lambda item: item[0])
_, (h_c, h_l, h_s, h_b) = h_rows[len(h_rows) // 2]
ef_med = statistics.median(walls[("native", "EditFirst")])
hf_med = statistics.median(walls[("xcloom-hot", "HotFirst")])

print(f"# {preset} ({repo} @ {sha[:12]}, scheme={scheme}, edit={edit_file})")
print(f"interleaved_rounds={rounds_n} (+1 first-patch round)  scope: plain xcodebuild full incremental .app vs xcloom hot signed .dylib patch")
print("")
print(f"native ColdSetup (one-time)        : {fmt(('native', 'ColdSetup'))}")
print(f"xcloom ColdSetup (one-time direct) : {fmt(('xcloom-hot', 'ColdSetup'))}")
print(f"native EditFirst (1st body edit)   : {fmt(('native', 'EditFirst'))}")
print(f"xcloom HotFirst (1st .dylib patch) : {fmt(('xcloom-hot', 'HotFirst'))}")
print(f"native Edit (warm {rounds_n} rounds)       : {fmt(('native', 'Edit'))}  [spread={e_spread_pct:.1f}%]")
print(f"xcloom Hot (warm {rounds_n} rounds)        : {fmt(('xcloom-hot', 'Hot'))}  [median-round compile={h_c}ms link={h_l}ms sign={h_s}ms size={h_b}B]")
print("")
print(f"speedup (warm native Edit vs xcloom Hot): {e_med / h_med:.1f}x ({e_med:.2f}s -> {h_med:.2f}s)")
print(f"speedup (1st native Edit vs xcloom Hot) : {ef_med / hf_med:.1f}x ({ef_med:.2f}s -> {hf_med:.2f}s)")
PY
)

printf '%s\n' "$SUMMARY_TXT"
if [ -n "$EXPORT_DIR" ]; then
  printf '%s\n' "$SUMMARY_TXT" >"$EXPORT_DIR/summary.txt"
fi
