#!/usr/bin/env bash
# Cross-worktree compilation-cache benchmark for `xcloom build --local`.
#
# Generates a representative multi-module iOS fixture (Swift frameworks, mixed ObjC/C framework,
# two local SwiftPM packages - one with resources, one with a Swift macro that pulls swift-syntax
# as a remote dependency -, asset catalogs, a storyboard, an app extension, App Intents and a
# run-script phase), commits it to a git repository, and measures five scenarios:
#
#   A  cold build in the first worktree
#   B  no-change rebuild in the same worktree
#   H  no-change rebuild in the same worktree from another agent session (different PATH order
#      and session-specific environment variables: the "hand-off" case)
#   C  first build in a second, brand-new worktree
#   D  one-line edit in the second worktree, then rebuild
#   E  two brand-new worktrees building at the same time
#
# under four configurations:
#
#   native        plain `xcodebuild` with Xcode's default settings (default DerivedData layout)
#   native-cache  plain `xcodebuild` + COMPILATION_CACHE_ENABLE_CACHING=YES only
#   xcloom-base   `xcloom build --local` built from the base revision (--xcloom-base)
#   xcloom          `xcloom build --local` under test (--xcloom; Swift .priors fix is ON by default)
#   xcloom-no-priors  xcloom with XCLOOM_CACHE_FIX_PRIORS=off (comparison baseline without .priors fix)
#   xcloom-priors   backward-compatible alias with XCLOOM_CACHE_FIX_PRIORS=on
#   xcloom-reuse    the same with XCLOOM_CACHE_REUSE_PRODUCTS=on (products of an identical tree
#                   are returned without running xcodebuild)
#   xcloom-prewarm  xcloom-reuse with XCLOOM_CACHE_PREWARM=on; the script waits for the background
#                   build started by scenario C to finish before the edit of scenario D
#
# The extra configurations (xcloom-reuse, xcloom-prewarm, xcloom-no-priors, xcloom-priors) are
# not in the default --configs list; pass them explicitly.
#
# Everything (fixture, worktrees, DerivedData, CAS, SwiftPM state) lives under --root. The script
# never boots simulators (generic simulator destination, CODE_SIGNING_ALLOWED=NO) and never talks
# to a remote XCLoom cluster (`build --local` only).
#
# Usage:
#   scripts/bench/worktree-cache.sh setup                 # fixture + git repo only
#   scripts/bench/worktree-cache.sh run [options]         # full matrix (setup is implicit)
#   scripts/bench/worktree-cache.sh ablate [options]      # xcloom with one knob off at a time
#   scripts/bench/worktree-cache.sh diff [options]        # correctness differential only
#   scripts/bench/worktree-cache.sh report [options]      # re-print the table from results.tsv
#   scripts/bench/worktree-cache.sh build --configs C --scenarios WT  # one ad-hoc build
#
# Output: a summary table on stdout, results.tsv / ablation.tsv and every xcodebuild log under
# <root>/logs. Metric definitions: scripts/bench/fixture/bench_metrics.py.
#
# Options:
#   --root DIR          bench root (default: /tmp/xcloom-bench-wtcache)
#   --configs LIST      comma list (default: native,native-cache,xcloom-base,xcloom)
#   --scenarios LIST    comma list (default: A,B,H,C,D,E)
#   --scale N           Swift files per framework in the fixture (default: 36)
#   --xcloom BIN        xcloom binary under test (default: $CARGO_TARGET_DIR/release/xcloom)
#   --xcloom-base BIN   baseline xcloom binary (required for the xcloom-base config)
#   --project DIR       use an existing git repo instead of generating the synthetic fixture
#   --oss-repo URL      clone a real open-source git repo into <root>/fixture (requires --oss-commit)
#   --oss-commit SHA    pinned commit SHA to check out when using --oss-repo
#   --xcodeproj NAME    .xcodeproj path relative to repo root (default: BenchApp.xcodeproj)
#   --scheme NAME       Xcode scheme to build (default: BenchApp)
#   --edit-file PATH    Swift file relative to worktree root for scenario D one-line edit
#   --untrusted         scrubbed-env hygiene for third-party OSS repos (env -i, empty HOME,
#                       CODE_SIGNING_ALLOWED=NO, --untrusted-pr by default, ephemeral --fallback-config,
#                       scrubbed git; set BENCH_UNTRUSTED_PR=0 only after auditing a repo)
#   --export-dir DIR    export sanitized results-round*.tsv, load.txt, summary.txt, and cache_report JSONs
#   --wait-load MAX     wait until 1-minute uptime load is below MAX before starting each round
#   --cleanup           remove --root automatically on script exit (after --export-dir completes)
#   --keep              keep previous per-config state instead of starting cold
#   --rounds N          repeat `run` N times (cold each time); the table shows median wall times
#
# Environment:
#   BENCH_SPM_REMOTE=github   resolve swift-syntax from its public repository instead of a local
#                             mirror of the SwiftPM cache (use a separate --root; needs network)
#   BENCH_ABLATIONS           subset for `ablate`, e.g. "all:|shared-spm-off:XCLOOM_CACHE_SHARED_SPM=off"
#   ABLATE_SCENARIOS          scenarios for `ablate` (default A,C)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CMD="${1:-run}"
[ $# -gt 0 ] && shift

ROOT="/tmp/xcloom-bench-wtcache"
CONFIGS="native,native-cache,xcloom-base,xcloom"
SCENARIOS="A,B,H,C,D,E"
SCALE=36
XCLOOM_BIN="${CARGO_TARGET_DIR:-target}/release/xcloom"
XCLOOM_BASE_BIN=""
PROJECT_DIR=""
OSS_REPO=""
OSS_COMMIT=""
XCODEPROJ=""
SCHEME=""
EDIT_FILE=""
UNTRUSTED=0
EXPORT_DIR=""
WAIT_LOAD=""
CLEANUP=0
KEEP=0
ROUNDS=1
while [ $# -gt 0 ]; do
  case "$1" in
    --rounds) ROUNDS="$2"; shift 2 ;;
    --root) ROOT="$2"; shift 2 ;;
    --configs) CONFIGS="$2"; shift 2 ;;
    --scenarios) SCENARIOS="$2"; shift 2 ;;
    --scale) SCALE="$2"; shift 2 ;;
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --xcloom-base) XCLOOM_BASE_BIN="$2"; shift 2 ;;
    --project) PROJECT_DIR="$2"; shift 2 ;;
    --oss-repo) OSS_REPO="$2"; shift 2 ;;
    --oss-commit) OSS_COMMIT="$2"; shift 2 ;;
    --xcodeproj) XCODEPROJ="$2"; shift 2 ;;
    --scheme) SCHEME="$2"; shift 2 ;;
    --edit-file) EDIT_FILE="$2"; shift 2 ;;
    --untrusted) UNTRUSTED=1; shift ;;
    --export-dir) EXPORT_DIR="$2"; shift 2 ;;
    --wait-load) WAIT_LOAD="$2"; shift 2 ;;
    --cleanup) CLEANUP=1; shift ;;
    --keep) KEEP=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$ROOT" in
  /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*) ;;
  *) echo "refusing --root outside a temporary directory: $ROOT" >&2; exit 2 ;;
esac

if [ -n "$OSS_REPO" ] && [ -z "$OSS_COMMIT" ]; then
  echo "--oss-repo requires --oss-commit <sha> to pin the checkout" >&2
  exit 2
fi
if [ -n "$OSS_REPO" ] && [ -n "$PROJECT_DIR" ]; then
  echo "pass either --project or --oss-repo, not both" >&2
  exit 2
fi

# Canonicalize (/tmp is a symlink to /private/tmp on macOS): SwiftPM reports package paths with
# symlinks resolved, so a non-canonical checkout path would make Xcode's own PROJECT_DIR prefix
# map miss for package targets and penalize the native configurations for a bench artifact.
mkdir -p "$ROOT"
ROOT="$(cd "$ROOT" && pwd -P)"
if [ "$CLEANUP" = 1 ]; then
  trap 'rm -rf "$ROOT"' EXIT
fi
FIXTURE="$ROOT/fixture"
RESULTS="$ROOT/results.tsv"
LOGDIR="$ROOT/logs"
EXTERNAL_PROJECT=0
if [ -n "$PROJECT_DIR" ] || [ -n "$OSS_REPO" ]; then
  EXTERNAL_PROJECT=1
fi
[ -n "$XCODEPROJ" ] || [ "$EXTERNAL_PROJECT" = 1 ] || XCODEPROJ="BenchApp.xcodeproj"
[ -n "$SCHEME" ] || [ "$EXTERNAL_PROJECT" = 1 ] || SCHEME="BenchApp"
DEST="generic/platform=iOS Simulator"
# Same architecture for every configuration (xcloom pins arm64 for generic simulator builds).
COMMON_SETTINGS=(CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES)

now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
log() { printf '[bench %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

# --------------------------------------------------------------------------------------- setup
swift_syntax_url() {
  # BENCH_SPM_REMOTE=github: resolve swift-syntax from its public repository (network) instead.
  if [ "${BENCH_SPM_REMOTE:-mirror}" = github ]; then echo "https://github.com/swiftlang/swift-syntax.git"; return; fi
  # Offline, reproducible remote dependency: mirror the SwiftPM repository cache when present.
  local mirror="$ROOT/mirrors/swift-syntax.git"
  if [ -d "$mirror" ]; then echo "file://$mirror"; return; fi
  local cached
  cached=$(ls -d "$HOME"/Library/Caches/org.swift.swiftpm/repositories/swift-syntax-* 2>/dev/null | head -1 || true)
  if [ -n "$cached" ] && git clone --quiet --mirror --no-hardlinks "$cached" "$mirror" 2>/dev/null; then
    echo "file://$mirror"
  else
    rm -rf "$mirror"
    echo "https://github.com/swiftlang/swift-syntax.git"
  fi
}

run_git() {
  if [ "$UNTRUSTED" = 1 ]; then
    mkdir -p "$ROOT/git-home"
    env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$ROOT/git-home" GIT_TERMINAL_PROMPT=0 \
      git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
  else
    git "$@"
  fi
}

resolve_external_metadata() {
  if [ -z "$XCODEPROJ" ]; then
    local found=()
    for p in "$FIXTURE"/*.xcodeproj; do
      [ -d "$p" ] && found+=("$(basename "$p")")
    done
    if [ "${#found[@]}" -eq 1 ]; then
      XCODEPROJ="${found[0]}"
    else
      echo "pass --xcodeproj <name> (found ${#found[@]} .xcodeproj bundles in $FIXTURE)" >&2
      exit 2
    fi
  fi
  [ -n "$SCHEME" ] || { echo "pass --scheme <name> when using --project or --oss-repo" >&2; exit 2; }
  if [ "$UNTRUSTED" = 1 ]; then
    /usr/bin/python3 -I - "$ROOT/untrusted-fallback.xcloom.json" "$XCODEPROJ" "$SCHEME" <<'PY'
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
  fi
}

setup_fixture() {
  if [ "$EXTERNAL_PROJECT" = 1 ]; then
    mkdir -p "$LOGDIR"
    if [ ! -f "$FIXTURE/.bench-ready" ]; then
      rm -rf "$FIXTURE"
      if [ -n "$PROJECT_DIR" ]; then
        [ -d "$PROJECT_DIR/.git" ] || { echo "--project is not a git repo: $PROJECT_DIR" >&2; exit 2; }
        log "cloning local project $PROJECT_DIR -> $FIXTURE"
        run_git clone --quiet --no-hardlinks "$PROJECT_DIR" "$FIXTURE"
      else
        log "cloning OSS repo $OSS_REPO @ $OSS_COMMIT -> $FIXTURE"
        run_git clone --quiet "$OSS_REPO" "$FIXTURE"
        run_git -C "$FIXTURE" checkout --quiet "$OSS_COMMIT"
      fi
      touch "$FIXTURE/.bench-ready"
      echo ".bench-ready" >> "$FIXTURE/.git/info/exclude"
    fi
    resolve_external_metadata
    log "external project ready: xcodeproj='$XCODEPROJ' scheme='$SCHEME' commit=$(run_git -C "$FIXTURE" rev-parse --short HEAD) untrusted=$UNTRUSTED"
    return
  fi
  if [ -f "$FIXTURE/.bench-ready" ]; then return; fi
  command -v xcodegen >/dev/null || { echo "xcodegen is required to generate the fixture (brew install xcodegen)" >&2; exit 1; }
  rm -rf "$FIXTURE"
  mkdir -p "$ROOT/mirrors" "$LOGDIR"
  local url; url=$(swift_syntax_url)
  log "generating fixture (scale=$SCALE, swift-syntax=$url)"
  "$HERE/fixture/gen-fixture.sh" "$FIXTURE" "$SCALE" "$url"
  log "resolving packages once to pin Package.resolved"
  (cd "$FIXTURE" && xcodebuild -resolvePackageDependencies -project "$XCODEPROJ" -scheme "$SCHEME" \
     -clonedSourcePackagesDirPath "$ROOT/setup-spm" -packageCachePath "$ROOT/setup-spm-cache" >"$LOGDIR/setup-resolve.log" 2>&1) \
    || { tail -20 "$LOGDIR/setup-resolve.log" >&2; exit 1; }
  grep -q "error:" "$LOGDIR/setup-resolve.log" && { tail -20 "$LOGDIR/setup-resolve.log" >&2; exit 1; }
  git -C "$FIXTURE" init --quiet -b main
  git -C "$FIXTURE" add -A
  git -C "$FIXTURE" -c user.name=bench -c user.email=bench@example.invalid commit --quiet -m "bench fixture"
  touch "$FIXTURE/.bench-ready"
  echo ".bench-ready" >> "$FIXTURE/.git/info/exclude"
}

new_worktree() { # <path>
  rm -rf "$1"
  run_git -C "$FIXTURE" worktree prune
  run_git -C "$FIXTURE" worktree add --quiet --detach "$1" HEAD
}

# --------------------------------------------------------------------------------------- builds
# build <config> <worktree> <label>  -> appends one row to results.tsv
build() {
  local cfg="$1" wt="$2" label="$3"
  local state="$ROOT/state/$cfg${BENCH_TAG:+-$BENCH_TAG}"
  local logf="$LOGDIR/$cfg${BENCH_TAG:+-$BENCH_TAG}-$label.log" jsonf="$LOGDIR/$cfg${BENCH_TAG:+-$BENCH_TAG}-$label.json"
  mkdir -p "$state" "$LOGDIR"
  local t0 t1 rc=0
  t0=$(now)
  case "$cfg" in
    native|native-cache)
      local extra=()
      [ "$cfg" = native-cache ] && extra+=(COMPILATION_CACHE_ENABLE_CACHING=YES)
      # Ad-hoc experiments only (never set by `run`): extra KEY=VALUE settings, space separated.
      # shellcheck disable=SC2206
      [ -n "${BENCH_EXTRA_SETTINGS:-}" ] && extra+=(${BENCH_EXTRA_SETTINGS})
      # Xcode's default DerivedData layout (one <Project>-<hash> folder per checkout path under a
      # shared root, CompilationCache.noindex shared at the root), relocated under --root.
      if [ "$UNTRUSTED" = 1 ]; then
        mkdir -p "$state/home" "$state/tmp"
        (cd "$wt" && env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C ${BENCH_ENV:-} \
           xcodebuild build -project "$XCODEPROJ" -scheme "$SCHEME" -configuration Debug \
           -destination "$DEST" -IDECustomDerivedDataLocation="$state/DerivedData" \
           -packageCachePath "$state/spm-cache" -showBuildTimingSummary \
           "${COMMON_SETTINGS[@]}" ${extra[@]+"${extra[@]}"}) >"$logf" 2>&1 || rc=$?
      else
        (cd "$wt" && env ${BENCH_ENV:-} xcodebuild build -project "$XCODEPROJ" -scheme "$SCHEME" -configuration Debug \
           -destination "$DEST" -IDECustomDerivedDataLocation="$state/DerivedData" \
           -packageCachePath "$state/spm-cache" -showBuildTimingSummary -skipMacroValidation -skipPackagePluginValidation \
           "${COMMON_SETTINGS[@]}" ${extra[@]+"${extra[@]}"}) >"$logf" 2>&1 || rc=$?
      fi
      ;;
    xcloom-base|xcloom|xcloom-reuse|xcloom-prewarm|xcloom-priors|xcloom-no-priors|xcloom-direct)
      local bin="$XCLOOM_BIN" reuse_env="" engine_args=()
      [ "$cfg" = xcloom-base ] && bin="$XCLOOM_BASE_BIN"
      [ "$cfg" = xcloom-reuse ] && reuse_env="XCLOOM_CACHE_REUSE_PRODUCTS=on"
      [ "$cfg" = xcloom-prewarm ] && reuse_env="XCLOOM_CACHE_REUSE_PRODUCTS=on XCLOOM_CACHE_PREWARM=on"
      [ "$cfg" = xcloom-priors ] && reuse_env="XCLOOM_CACHE_FIX_PRIORS=on"
      [ "$cfg" = xcloom-no-priors ] && reuse_env="XCLOOM_CACHE_FIX_PRIORS=off"
      [ "$cfg" = xcloom-direct ] && engine_args+=(--engine direct)
      [ -x "$bin" ] || { echo "missing xcloom binary for $cfg: '$bin'" >&2; exit 1; }
      # XCLOOM_BENCH_LOG: log hook of the instrumented baseline build (see docs). Its value is kept
      # constant per worktree because xcodebuild folds the environment into some task signatures.
      local blog="$state/last-$(basename "$wt").log"
      rm -f "$blog"
      if [ "$UNTRUSTED" = 1 ]; then
        mkdir -p "$state/home" "$state/tmp"
        local untrusted_args=()
        if [ "${BENCH_UNTRUSTED_PR:-1}" != 0 ]; then
          untrusted_args+=(--untrusted-pr)
        fi
        env -i HOME="$state/home" TMPDIR="$state/tmp" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
          XCLOOM_LOCAL_CACHE_DIR="$state/xcloom-cache" XCLOOM_BENCH_LOG="$blog" $reuse_env ${BENCH_ENV:-} ${BENCH_XCLOOM_ENV:-} \
          "$bin" build --local ${engine_args[@]+"${engine_args[@]}"} ${untrusted_args[@]+"${untrusted_args[@]}"} \
          --fallback-config "$ROOT/untrusted-fallback.xcloom.json" \
          --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --json \
          >"$jsonf" 2>"$logf.stderr" || rc=$?
      else
        env XCLOOM_LOCAL_CACHE_DIR="$state/xcloom-cache" XCLOOM_BENCH_LOG="$blog" $reuse_env ${BENCH_ENV:-} ${BENCH_XCLOOM_ENV:-} \
          "$bin" build --local ${engine_args[@]+"${engine_args[@]}"} --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --json \
          >"$jsonf" 2>"$logf.stderr" || rc=$?
      fi
      t1=$(now)
      if [ -f "$blog" ]; then
        mv "$blog" "$logf"
      else
        local wlog
        wlog=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("xcodebuild_log") or "")' "$jsonf" 2>/dev/null || true)
        if [ -n "$wlog" ] && [ -f "$wlog" ]; then cp "$wlog" "$logf"; else : >"$logf"; fi
      fi
      ;;
    *) echo "unknown config $cfg" >&2; exit 2 ;;
  esac
  [ -n "${t1:-}" ] || t1=$(now)
  local wall; wall=$(/usr/bin/perl -e "printf '%.1f', $t1 - $t0")
  local metrics
  metrics=$(/usr/bin/python3 -I "$HERE/fixture/bench_metrics.py" "$cfg" "$logf" "$jsonf")
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cfg${BENCH_TAG:+-$BENCH_TAG}" "$label" "$(basename "$wt")" "$wall" "$rc" "$metrics" "$logf" >>"$RESULTS"
  log "$cfg $label: wall=${wall}s rc=$rc $metrics"
}

edit_one_line() { # <worktree>: change one line of a function body in a low-level module
  if [ -n "$EDIT_FILE" ]; then
    local target="$1/$EDIT_FILE"
    [ -f "$target" ] || { echo "missing --edit-file in worktree: $target" >&2; exit 1; }
    printf '\nprivate let xcloomBenchOneLineEditMarker = 1\n' >>"$target"
  elif [ "$EXTERNAL_PROJECT" = 1 ]; then
    echo "scenario D on --project/--oss-repo requires --edit-file <relative-swift-path>" >&2
    exit 2
  else
    /usr/bin/perl -0pi -e 's/let tagBonus = Double\(tags.count\) \* 0.5/let tagBonus = Double(tags.count) * 0.75/' "$1/CoreModel/Model7.swift"
  fi
}

has() { case ",$1," in *",$2,"*) return 0 ;; *) return 1 ;; esac; }

# Wait for the background build that a build's JSON result reports (xcloom-prewarm), if any.
wait_background_build() { # <json>
  local pid
  pid=$(/usr/bin/python3 -I -c 'import json,sys
b = (json.load(open(sys.argv[1])).get("product_reuse") or {}).get("background_build") or {}
print(b.get("pid") or "")' "$1" 2>/dev/null || true)
  [ -n "$pid" ] || { log "no background build reported in $1"; return 0; }
  local t0; t0=$(now)
  while kill -0 "$pid" 2>/dev/null; do sleep 0.2; done
  log "background build $pid finished after $(/usr/bin/perl -e "printf '%.1f', $(now) - $t0")s"
}

# Environment of "another agent session" for scenario H: different PATH order + session ids.
handoff_env() {
  echo "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin AGENT_SESSION_ID=h$RANDOM$RANDOM TERM_SESSION_ID=w9t9p9:$RANDOM"
}

run_config() {
  local cfg="$1"
  local st="$ROOT/state/$cfg${BENCH_TAG:+-$BENCH_TAG}" w="$ROOT/wt/$cfg${BENCH_TAG:+-$BENCH_TAG}"
  if [ "$KEEP" = 0 ]; then rm -rf "$st" "$w"; fi
  mkdir -p "$st" "$w"
  [ -d "$w/wt1" ] || new_worktree "$w/wt1"
  if has "$SCENARIOS" A; then build "$cfg" "$w/wt1" A; fi
  if has "$SCENARIOS" B; then build "$cfg" "$w/wt1" B; fi
  if has "$SCENARIOS" H; then BENCH_ENV="$(handoff_env)" build "$cfg" "$w/wt1" H; fi
  if has "$SCENARIOS" C || has "$SCENARIOS" D; then new_worktree "$w/wt2"; fi
  if has "$SCENARIOS" C; then build "$cfg" "$w/wt2" C; fi
  if [ "$cfg" = xcloom-prewarm ] && has "$SCENARIOS" C; then wait_background_build "$LOGDIR/$cfg${BENCH_TAG:+-$BENCH_TAG}-C.json"; fi
  if has "$SCENARIOS" D; then edit_one_line "$w/wt2"; build "$cfg" "$w/wt2" D; fi
  if has "$SCENARIOS" E; then
    new_worktree "$w/wt3"; new_worktree "$w/wt4"
    local t0 t1; t0=$(now)
    build "$cfg" "$w/wt3" E1 & local p1=$!
    build "$cfg" "$w/wt4" E2 & local p2=$!
    wait "$p1"; wait "$p2"
    t1=$(now)
    printf '%s\tE\tboth\t%s\t0\t-\t-\t-\t-\t-\t-\n' "$cfg" "$(/usr/bin/perl -e "printf '%.1f', $t1 - $t0")" >>"$RESULTS"
  fi
}

# One xcloom knob turned off at a time (scenarios A then C), to prove what each one buys.
ABLATIONS="${BENCH_ABLATIONS:-all:|prefix-map-off:XCLOOM_CACHE_PREFIX_MAP=off|shared-modules-off:XCLOOM_CACHE_SHARED_MODULES=off|shared-spm-off:XCLOOM_CACHE_SHARED_SPM=off|env-inherit:XCLOOM_BUILD_ENV=inherit}"
ablate() {
  local IFS='|'
  for item in $ABLATIONS; do
    local tag="${item%%:*}" knob="${item#*:}"
    IFS=' '
    for _ in $(seq 1 "$ROUNDS"); do
      BENCH_TAG="$tag" BENCH_XCLOOM_ENV="$knob" SCENARIOS="${ABLATE_SCENARIOS:-A,C}" run_config xcloom
    done
    IFS='|'
  done
}

report() {
  [ -f "$RESULTS" ] || { echo "no results at $RESULTS" >&2; exit 1; }
  /usr/bin/python3 -I "$HERE/fixture/bench_report.py" "$RESULTS"
}

wait_low_load() { # <label>
  [ -n "$WAIT_LOAD" ] || return 0
  for _ in $(seq 1 60); do
    local l1
    l1=$(uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/')
    if /usr/bin/python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$l1" "$WAIT_LOAD"; then
      return 0
    fi
    sleep 5
  done
  log "wait-load ($1): timed out waiting for load < $WAIT_LOAD (current: $(uptime))"
}

export_sanitized_tsv() { # <src> <dst>
  /usr/bin/python3 -I - "$1" "$2" "$ROOT" <<'PY'
import sys
src, dst, root = sys.argv[1:4]
text = open(src, encoding="utf-8").read().replace(root, "<bench-root>")
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

export_phase_timings_json() { # <logdir> <cfg> <dst_json>
  /usr/bin/python3 -I - "$1" "$2" "$3" "$ROOT" <<'PY'
import json, os, sys
logdir, cfg, dst, root = sys.argv[1:5]
out = {}
for scen in ("A", "B", "H", "C", "D"):
    p = os.path.join(logdir, f"{cfg}-{scen}.json")
    if not os.path.isfile(p):
        continue
    try:
        pt = json.load(open(p, encoding="utf-8")).get("phase_timings_ms")
    except Exception:
        pt = None
    if isinstance(pt, dict):
        out[scen] = pt
if not out:
    sys.exit(0)
text = json.dumps(out, indent=2, sort_keys=True).replace(root, "<bench-root>") + "\n"
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

export_cache_report_json() { # <src_json> <dst_json>
  [ -f "$1" ] || return 0
  /usr/bin/python3 -I - "$1" "$2" "$ROOT" <<'PY'
import json, sys
src, dst, root = sys.argv[1:4]
raw = json.load(open(src, encoding="utf-8"))
rep = raw.get("cache_report")
if rep is None:
    sys.exit(0)
text = json.dumps(rep, indent=2, sort_keys=True).replace(root, "<bench-root>") + "\n"
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

TSV_HEADER='config\tscenario\tworktree\twall_s\trc\ttasks\tcacheable\thits\tmisses\tuncached_s\tlog\n'
case "$CMD" in
  setup) setup_fixture; echo "$FIXTURE" ;;
  build) # one ad-hoc build: build --configs <cfg> [--scenarios <worktree-name>]
    setup_fixture
    RESULTS="$ROOT/manual.tsv"
    c="${CONFIGS%%,*}"; n="${SCENARIOS%%,*}"; [ "$n" = A ] && n=wt1
    [ -d "$ROOT/wt/$c/$n" ] || { mkdir -p "$ROOT/wt/$c"; new_worktree "$ROOT/wt/$c/$n"; }
    [ -f "$RESULTS" ] || printf "$TSV_HEADER" >"$RESULTS"
    build "$c" "$ROOT/wt/$c/$n" "manual-$n-$(date +%H%M%S)" ;;
  run)
    setup_fixture
    mkdir -p "$LOGDIR"
    if [ -n "$EXPORT_DIR" ]; then
      mkdir -p "$EXPORT_DIR"
      : >"$EXPORT_DIR/load.txt"
    fi
    IFS=',' read -r -a cfgs <<<"$CONFIGS"
    rounds=()
    for i in $(seq 1 "$ROUNDS"); do
      wait_low_load "round-$i-start"
      local_u_start="$(uptime)"
      log "round $i uptime (start): $local_u_start"
      [ -n "$EXPORT_DIR" ] && printf 'round-%d-start: %s\n' "$i" "$local_u_start" >>"$EXPORT_DIR/load.txt"
      if [ "$KEEP" = 0 ] || [ ! -f "$RESULTS" ]; then printf "$TSV_HEADER" >"$RESULTS"; fi
      for c in "${cfgs[@]}"; do run_config "$c"; done
      local_u_end="$(uptime)"
      log "round $i uptime (end): $local_u_end"
      [ -n "$EXPORT_DIR" ] && printf 'round-%d-end:   %s\n' "$i" "$local_u_end" >>"$EXPORT_DIR/load.txt"
      if [ "$ROUNDS" -gt 1 ]; then cp "$RESULTS" "$ROOT/results-round$i.tsv"; rounds+=("$ROOT/results-round$i.tsv"); fi
      if [ -n "$EXPORT_DIR" ]; then
        export_sanitized_tsv "$RESULTS" "$EXPORT_DIR/results-round$i.tsv"
        for c in "${cfgs[@]}"; do
          if [ "$c" = xcloom ]; then
            export_phase_timings_json "$LOGDIR" "$c" "$EXPORT_DIR/phase-timings-$c-round$i.json"
          fi
        done
        if [ "$i" = 1 ]; then
          for c in "${cfgs[@]}"; do
            export_cache_report_json "$LOGDIR/$c-C.json" "$EXPORT_DIR/cache-report-$c-C.json"
            export_cache_report_json "$LOGDIR/$c-D.json" "$EXPORT_DIR/cache-report-$c-D.json"
          done
        fi
      fi
    done
    if [ "$ROUNDS" -gt 1 ]; then
      if [ -n "$EXPORT_DIR" ]; then
        /usr/bin/python3 -I "$HERE/fixture/bench_report.py" "${rounds[@]}" | tee "$EXPORT_DIR/summary.txt"
      else
        /usr/bin/python3 -I "$HERE/fixture/bench_report.py" "${rounds[@]}"
      fi
    else
      if [ -n "$EXPORT_DIR" ]; then
        report | tee "$EXPORT_DIR/summary.txt"
      else
        report
      fi
    fi
    ;;
  ablate)
    setup_fixture
    RESULTS="$ROOT/ablation.tsv"
    printf "$TSV_HEADER" >"$RESULTS"
    ablate
    report
    ;;
  diff) setup_fixture; /bin/bash "$HERE/fixture/diff-check.sh" "$ROOT" "$XCLOOM_BIN" ;;
  report) report ;;
  *) echo "unknown command: $CMD" >&2; exit 2 ;;
esac
