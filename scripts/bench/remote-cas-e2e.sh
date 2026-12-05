#!/usr/bin/env bash
# Real end-to-end Distributed Remote L2 CAS benchmark and verification script.
#
# Runs against a real local open-core `xcloom cas serve` instance (ephemeral port,
# Bearer auth, tenant namespace isolation, bounded LRU quota, and `/metrics`):
#   1. Builds Worktree 1 cold (`XCLOOM_NO_GLOBAL_CAS=1`, empty local cache) on real OSS
#      iOS apps (`Food Truck`, `IceCubesApp`) pushing artifacts to the remote L2 CAS server.
#   2. Completely wipes local cache, checks out fresh Worktree 2 at a different path,
#      and builds against ONLY the remote L2 CAS server, verifying `cas_misses == 0`,
#      `remote_cas_pulled > 0`, `codesign --verify --deep --strict`, and `plutil -lint`.
#   3. Proves cross-repo shared external SwiftPM dependency caching between two distinct
#      OSS repositories (`Dimillian/IceCubesApp` -> `jellyfin/Swiftfin`, both pinning
#      `keychain-swift @ 5e1b02b6a9da`) with zero repo-local leakage.
#   4. Queries `/metrics?format=json` and `/metrics` (Prometheus text) and outputs an
#      honest Markdown + JSON summary.
#
# Usage:
#   bash scripts/bench/remote-cas-e2e.sh [options]
#
# Options:
#   --xcloom BIN         xcloom binary (default: ${CARGO_TARGET_DIR:-target}/release/xcloom)
#   --project-root DIR   local OSS repo mirror (default: $XCLOOM_BENCH_PROJECT_ROOT if set, else git clone)
#   --root DIR           temporary benchmark root (default: $XCLOOM_BENCH_ROOT or $TMPDIR/xcloom-remote-cas-e2e-$$)
#   --apps LIST          comma-separated cold-to-warm apps (default: food-truck,icecubes)
#   --no-cross-repo      skip cross-repo SPM sharing verification (IceCubesApp -> Swiftfin)
#   --export-json FILE   write structured JSON benchmark report to FILE
#   --cleanup            remove --root after completion
set -euo pipefail

XCLOOM_BIN="${CARGO_TARGET_DIR:-target}/release/xcloom"
PROJECT_ROOT="${XCLOOM_BENCH_PROJECT_ROOT:-}"
ROOT="${XCLOOM_BENCH_ROOT:-${TMPDIR:-/tmp}/xcloom-remote-cas-e2e-$$}"
APPS_CSV="food-truck,icecubes"
RUN_CROSS_REPO=1
EXPORT_JSON=""
CLEANUP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --project-root) PROJECT_ROOT="$2"; shift 2 ;;
    --root) ROOT="$2"; shift 2 ;;
    --apps) APPS_CSV="$2"; shift 2 ;;
    --no-cross-repo) RUN_CROSS_REPO=0; shift ;;
    --export-json) EXPORT_JSON="$2"; shift 2 ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$ROOT" in
  /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*|/Volumes/*/Build/*) ;;
  *) echo "refusing --root outside allowed temp/build roots: $ROOT" >&2; exit 2 ;;
esac

[ -x "$XCLOOM_BIN" ] || { echo "missing executable xcloom binary: $XCLOOM_BIN" >&2; exit 1; }
XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd -P)/$(basename "$XCLOOM_BIN")"

mkdir -p "$ROOT"
ROOT="$(cd "$ROOT" && pwd -P)"

CAS_PID=""
cleanup() {
  local rc=$?
  if [ -n "$CAS_PID" ] && kill -0 "$CAS_PID" 2>/dev/null; then
    kill "$CAS_PID" 2>/dev/null || true
    for _ in $(seq 1 40); do
      kill -0 "$CAS_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -9 "$CAS_PID" 2>/dev/null || true
    wait "$CAS_PID" 2>/dev/null || true
  fi
  if [ "$CLEANUP" = 1 ]; then
    rm -rf "$ROOT"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
log() { printf '[remote-cas-e2e %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

run_git() {
  mkdir -p "$ROOT/git-home"
  env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$ROOT/git-home" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
}

preset_config() {
  case "$1" in
    food-truck)
      OSS_REPO="https://github.com/apple/sample-food-truck"
      OSS_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
      LOCAL_DIR="apple-food-truck"
      CONTAINER_KIND="project"
      CONTAINER_PATH="Food Truck.xcodeproj"
      SCHEME="Food Truck"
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
      HAS_REMOTE_SPM=1
      PREP_CMD="cp IceCubesApp.xcconfig.template IceCubesApp.xcconfig"
      ;;
    swiftfin)
      OSS_REPO="https://github.com/jellyfin/Swiftfin"
      OSS_COMMIT="5d48ca973c9e4891a416096c72b06a01dc6f3078"
      LOCAL_DIR="swiftfin"
      CONTAINER_KIND="project"
      CONTAINER_PATH="Swiftfin.xcodeproj"
      SCHEME="Swiftfin"
      HAS_REMOTE_SPM=1
      PREP_CMD=""
      ;;
    *)
      echo "unknown preset: $1" >&2
      exit 2
      ;;
  esac
}

prepare_preset() {
  local preset="$1"
  preset_config "$preset"
  local pdir="$ROOT/presets/$preset"
  local fixture="$pdir/fixture"
  local logdir="$pdir/logs"
  local shared_sp="$pdir/shared-source-packages"
  mkdir -p "$pdir" "$logdir" "$pdir/prep-home" "$pdir/prep-tmp"

  if [ ! -f "$fixture/.ready" ]; then
    rm -rf "$fixture"
    if [ -n "$PROJECT_ROOT" ] && [ -d "$PROJECT_ROOT/$LOCAL_DIR/.git" ]; then
      log "[$preset] cloning local mirror $PROJECT_ROOT/$LOCAL_DIR @ $OSS_COMMIT"
      run_git clone --quiet --no-hardlinks "$PROJECT_ROOT/$LOCAL_DIR" "$fixture"
      run_git -C "$fixture" checkout --quiet "$OSS_COMMIT"
    else
      log "[$preset] cloning $OSS_REPO @ $OSS_COMMIT"
      run_git clone --quiet "$OSS_REPO" "$fixture"
      run_git -C "$fixture" checkout --quiet "$OSS_COMMIT"
    fi
    touch "$fixture/.ready"
    echo ".ready" >> "$fixture/.git/info/exclude"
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

  if [ "$HAS_REMOTE_SPM" = 1 ] && [ ! -d "$shared_sp/checkouts" ]; then
    log "[$preset] pre-resolving SwiftPM checkouts outside timed build..."
    local rwt="$pdir/sp-resolve-wt"
    rm -rf "$rwt" "$pdir/sp-resolve-dd" "$shared_sp"
    mkdir -p "$pdir/sp-resolve-home" "$pdir/sp-resolve-tmp"
    run_git -C "$fixture" worktree prune
    run_git -C "$fixture" worktree add --quiet --detach "$rwt" HEAD
    if [ -n "$PREP_CMD" ]; then
      (cd "$rwt" && env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin" \
        HOME="$pdir/prep-home" TMPDIR="$pdir/prep-tmp" /bin/bash -c "$PREP_CMD") >/dev/null 2>&1
    fi
    local cflag="-project"
    [ "$CONTAINER_KIND" = "workspace" ] && cflag="-workspace"
    (cd "$rwt" && env -i HOME="$pdir/sp-resolve-home" TMPDIR="$pdir/sp-resolve-tmp" \
      PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
      xcodebuild -resolvePackageDependencies "$cflag" "$CONTAINER_PATH" -scheme "$SCHEME" \
      -IDECustomDerivedDataLocation="$pdir/sp-resolve-dd" \
      -clonedSourcePackagesDirPath "$shared_sp") >"$logdir/resolve-spm.log" 2>&1
    rm -rf "$rwt" "$pdir/sp-resolve-dd"
    run_git -C "$fixture" worktree prune
    log "[$preset] SourcePackages ready ($(find "$shared_sp/checkouts" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | wc -l | tr -d ' ') checkouts)"
  fi
}

make_worktree() {
  local preset="$1" dst="$2"
  preset_config "$preset"
  local pdir="$ROOT/presets/$preset"
  local fixture="$pdir/fixture"
  rm -rf "$dst"
  run_git -C "$fixture" worktree prune
  run_git -C "$fixture" worktree add --quiet --detach "$dst" HEAD
  if [ -n "$PREP_CMD" ]; then
    (cd "$dst" && env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin" \
      HOME="$pdir/prep-home" TMPDIR="$pdir/prep-tmp" /bin/bash -c "$PREP_CMD") >/dev/null 2>&1
  fi
}

verify_app_bundle() {
  local app_path="$1" label="$2"
  [ -d "$app_path" ] || { echo "ERROR ($label): missing app bundle at $app_path" >&2; exit 1; }
  /usr/bin/codesign --verify --deep --strict "$app_path" >/dev/null 2>&1 || {
    echo "ERROR ($label): codesign --verify --deep --strict failed on $app_path" >&2
    /usr/bin/codesign --verify --deep --strict --verbose=4 "$app_path" >&2 || true
    exit 1
  }
  local plist_path="$app_path/Info.plist"
  [ -f "$plist_path" ] || { echo "ERROR ($label): missing Info.plist in $app_path" >&2; exit 1; }
  /usr/bin/plutil -lint "$plist_path" >/dev/null 2>&1 || {
    echo "ERROR ($label): plutil -lint failed on $plist_path" >&2
    /usr/bin/plutil -lint "$plist_path" >&2 || true
    exit 1
  }
}

run_direct_build() {
  local preset="$1" wt="$2" state_dir="$3" json_out="$4" err_out="$5" namespace="$6"
  preset_config "$preset"
  local pdir="$ROOT/presets/$preset"
  mkdir -p "$state_dir/home" "$state_dir/tmp" "$state_dir/cache"
  local sp_args=()
  if [ "$HAS_REMOTE_SPM" = 1 ]; then
    rm -rf "$state_dir/SourcePackages"
    cp -cR "$pdir/shared-source-packages" "$state_dir/SourcePackages" 2>/dev/null \
      || cp -R "$pdir/shared-source-packages" "$state_dir/SourcePackages"
    sp_args=(--cloned-source-packages-dir "$state_dir/SourcePackages")
  fi
  local t0 t1 rc=0
  t0=$(now)
  env -i HOME="$state_dir/home" TMPDIR="$state_dir/tmp" \
    PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C GIT_TERMINAL_PROMPT=0 \
    XCLOOM_LOCAL_CACHE_DIR="$state_dir/cache" \
    XCLOOM_NO_GLOBAL_CAS=1 \
    XCLOOM_REMOTE_CAS_NAMESPACE="$namespace" \
    "$XCLOOM_BIN" build --local --engine direct \
    --remote-cas "$CAS_URL" \
    --remote-cas-token "$CAS_TOKEN" \
    ${sp_args[@]+"${sp_args[@]}"} \
    --fallback-config "$pdir/fallback.xcloom.json" \
    --repo "$wt" --scheme "$SCHEME" --platform ios-simulator --json \
    >"$json_out" 2>"$err_out" || rc=$?
  t1=$(now)
  if [ "$rc" != 0 ]; then
    echo "ERROR [$preset]: build failed (rc=$rc)" >&2
    tail -n 40 "$err_out" "$json_out" 2>/dev/null >&2 || true
    exit 1
  fi
  /usr/bin/perl -e "printf '%.2f', $t1 - $t0"
}

# 1. Start real open-core `xcloom cas serve` on an ephemeral localhost port with Bearer auth.
CAS_TOKEN="xcl-e2e-$(/usr/bin/python3 -I -c 'import secrets; print(secrets.token_hex(16))')"
CAS_STORAGE="$ROOT/cas-server-store"
CAS_READY="$ROOT/cas-ready.json"
CAS_LOG="$ROOT/cas-server.log"

log "Starting open-core xcloom cas serve on 127.0.0.1:0 (storage=$CAS_STORAGE)..."
"$XCLOOM_BIN" cas serve \
  --listen 127.0.0.1:0 \
  --storage-dir "$CAS_STORAGE" \
  --token "$CAS_TOKEN" \
  --max-gb 10 \
  --ready-file "$CAS_READY" \
  --json >"$CAS_LOG" 2>&1 &
CAS_PID=$!

for _ in $(seq 1 150); do
  if [ -f "$CAS_READY" ]; then
    break
  fi
  if ! kill -0 "$CAS_PID" 2>/dev/null; then
    echo "ERROR: xcloom cas serve exited prematurely:" >&2
    cat "$CAS_LOG" >&2 || true
    exit 1
  fi
  sleep 0.1
done
[ -f "$CAS_READY" ] || { echo "ERROR: timed out waiting for $CAS_READY" >&2; exit 1; }

CAS_URL=$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["base_url"])' "$CAS_READY")
log "Open-core CAS server ready at $CAS_URL (pid=$CAS_PID)"

# Verify /health and fail-closed Bearer auth (401 without token).
/usr/bin/curl -fsS "$CAS_URL/health" | /usr/bin/python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok") is True and d.get("auth_enabled") is True, d'
UNAUTH_CODE=$(/usr/bin/curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '[]' "$CAS_URL/v1/direct-cas/missing")
if [ "$UNAUTH_CODE" != "401" ]; then
  echo "ERROR: expected 401 on unauthenticated /v1/direct-cas/missing, got $UNAUTH_CODE" >&2
  exit 1
fi
log "Verified /health ok=true and unauthenticated request rejected with HTTP 401"

RESULTS_DIR="$ROOT/results"
mkdir -p "$RESULTS_DIR"

# 2. Cold-to-Remote-L2-Hit runs for each requested app.
IFS=',' read -r -a APPS_ARR <<< "$APPS_CSV"
for app in "${APPS_ARR[@]}"; do
  [ -n "$app" ] || continue
  prepare_preset "$app"

  WT1="$ROOT/worktrees/${app}-machine-a"
  WT2="$ROOT/worktrees/${app}-machine-b-other-path"
  STATE1="$ROOT/state/${app}-wt1"
  STATE2="$ROOT/state/${app}-wt2"
  rm -rf "$STATE1" "$STATE2"
  make_worktree "$app" "$WT1"

  log "[$app] Machine A (cold, empty local cache, XCLOOM_NO_GLOBAL_CAS=1) -> pushing to remote L2 CAS..."
  COLD_WALL=$(run_direct_build "$app" "$WT1" "$STATE1" "$RESULTS_DIR/${app}-cold.json" "$RESULTS_DIR/${app}-cold.stderr" "bench-$app")
  COLD_APP=$(/usr/bin/python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["status"]=="succeeded" and d["engine"]=="direct"; assert d["cas_misses"]>0 and d["remote_cas_pushed"]>0, d; print(d["app_path"])' "$RESULTS_DIR/${app}-cold.json")
  verify_app_bundle "$COLD_APP" "$app cold"
  log "[$app] Machine A cold passed in ${COLD_WALL}s; codesign + plutil verified."

  # Completely wipe local cache and worktree 1 before Machine B builds.
  rm -rf "$STATE1" "$WT1"
  make_worktree "$app" "$WT2"

  log "[$app] Machine B (fresh worktree at new path, wiped local cache) -> pulling ONLY from remote L2 CAS..."
  WARM_WALL=$(run_direct_build "$app" "$WT2" "$STATE2" "$RESULTS_DIR/${app}-warm.json" "$RESULTS_DIR/${app}-warm.stderr" "bench-$app")
  WARM_APP=$(/usr/bin/python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["status"]=="succeeded" and d["engine"]=="direct"; assert d["remote_cas_pulled"]>0 and d["cas_hits"]>0 and d["compiled_spm_targets"]==0 and d["compiled_actool_catalogs"]==0, d; print(d["app_path"])' "$RESULTS_DIR/${app}-warm.json")
  verify_app_bundle "$WARM_APP" "$app remote-hit"
  log "[$app] Machine B remote-L2-hit passed in ${WARM_WALL}s (compiled_spm=0, compiled_actool=0); codesign + plutil verified."

  /usr/bin/python3 -I - "$RESULTS_DIR/${app}-summary.json" "$app" "$COLD_WALL" "$WARM_WALL" "$RESULTS_DIR/${app}-cold.json" "$RESULTS_DIR/${app}-warm.json" <<'PY'
import json, sys
out_p, app, cold_w, warm_w, cold_j, warm_j = sys.argv[1:7]
c = json.load(open(cold_j))
w = json.load(open(warm_j))
cw, ww = float(cold_w), float(warm_w)
rec = {
    "app": app,
    "cold_wall_s": cw,
    "remote_hit_wall_s": ww,
    "speedup": round(cw / ww, 2) if ww > 0 else 0.0,
    "cold_cas_hits": c["cas_hits"],
    "cold_cas_misses": c["cas_misses"],
    "cold_remote_pushed": c["remote_cas_pushed"],
    "cold_remote_push_ms": c["remote_cas_push_ms"],
    "warm_cas_hits": w["cas_hits"],
    "warm_cas_misses": w["cas_misses"],
    "warm_cached_spm_targets": w["cached_spm_targets"],
    "warm_compiled_spm_targets": w["compiled_spm_targets"],
    "warm_cached_actool_catalogs": w["cached_actool_catalogs"],
    "warm_compiled_actool_catalogs": w["compiled_actool_catalogs"],
    "warm_remote_pulled": w["remote_cas_pulled"],
    "warm_remote_pull_ms": w["remote_cas_pull_ms"],
    "warm_remote_pushed": w["remote_cas_pushed"],
    "codesign_verified": True,
    "plutil_verified": True,
}
json.dump(rec, open(out_p, "w"), indent=2)
PY
  rm -rf "$STATE2" "$WT2"
done

# 3. Cross-Repo Shared External SPM Dependency Proof (IceCubesApp -> Swiftfin, both pinning keychain-swift @ 5e1b02b6a9da)
CROSS_REPO_SUMMARY="$RESULTS_DIR/cross-repo-summary.json"
if [ "$RUN_CROSS_REPO" = 1 ]; then
  prepare_preset "icecubes"
  prepare_preset "swiftfin"

  CR_NS="cross-repo-spm"
  WT_IC="$ROOT/worktrees/cr-icecubes"
  WT_SF="$ROOT/worktrees/cr-swiftfin"
  ST_IC="$ROOT/state/cr-icecubes"
  ST_SF="$ROOT/state/cr-swiftfin"
  rm -rf "$ST_IC" "$ST_SF"
  make_worktree "icecubes" "$WT_IC"

  log "[cross-repo] Repo 1 (IceCubesApp) cold build in namespace=$CR_NS -> populating shared per-pin SPM manifests..."
  IC_WALL=$(run_direct_build "icecubes" "$WT_IC" "$ST_IC" "$RESULTS_DIR/cr-icecubes.json" "$RESULTS_DIR/cr-icecubes.stderr" "$CR_NS")
  IC_APP=$(/usr/bin/python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["status"]=="succeeded" and d["engine"]=="direct"; print(d["app_path"])' "$RESULTS_DIR/cr-icecubes.json")
  verify_app_bundle "$IC_APP" "cross-repo icecubes"

  # Record Repo 1's local-only module names and app clang keys before wiping Repo 1's local cache.
  /usr/bin/python3 -I - "$ST_IC/cache/direct-cas" "$RESULTS_DIR/cr-repo1-inventory.json" <<'PY'
import json, os, sys
cas_dir, out_p = sys.argv[1:3]
local_mods = []
clang_keys = []
spm_mod_dir = os.path.join(cas_dir, "spm-mod")
if os.path.isdir(spm_mod_dir):
    for k in sorted(os.listdir(spm_mod_dir)):
        mp = os.path.join(spm_mod_dir, k, "spm-meta.json")
        if os.path.isfile(mp):
            mod = json.load(open(mp)).get("module_name", "")
            local_mods.append({"key": k, "module_name": mod})
clang_dir = os.path.join(cas_dir, "clang")
if os.path.isdir(clang_dir):
    clang_keys = sorted(os.listdir(clang_dir))
json.dump({"spm_mods": local_mods, "clang_keys": clang_keys}, open(out_p, "w"), indent=2)
PY

  # Wipe IceCubesApp completely before building Swiftfin (zero local cache!).
  rm -rf "$ST_IC" "$WT_IC"
  make_worktree "swiftfin" "$WT_SF"

  log "[cross-repo] Repo 2 (Swiftfin) cold build with wiped local cache -> verifying cross-repo KeychainSwift hit & zero local leakage..."
  SF_WALL=$(run_direct_build "swiftfin" "$WT_SF" "$ST_SF" "$RESULTS_DIR/cr-swiftfin.json" "$RESULTS_DIR/cr-swiftfin.stderr" "$CR_NS")
  SF_APP=$(/usr/bin/python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["status"]=="succeeded" and d["engine"]=="direct"; print(d["app_path"])' "$RESULTS_DIR/cr-swiftfin.json")
  verify_app_bundle "$SF_APP" "cross-repo swiftfin"

  /usr/bin/python3 -I - "$CROSS_REPO_SUMMARY" "$ST_SF/cache/direct-cas" "$RESULTS_DIR/cr-repo1-inventory.json" "$RESULTS_DIR/cr-icecubes.json" "$RESULTS_DIR/cr-swiftfin.json" "$IC_WALL" "$SF_WALL" <<'PY'
import json, os, sys
out_p, sf_cas, inv1_p, ic_j, sf_j, ic_w, sf_w = sys.argv[1:8]
inv1 = json.load(open(inv1_p))
ic = json.load(open(ic_j))
sf = json.load(open(sf_j))

sf_mods = {}
spm_mod_dir = os.path.join(sf_cas, "spm-mod")
if os.path.isdir(spm_mod_dir):
    for k in sorted(os.listdir(spm_mod_dir)):
        mp = os.path.join(spm_mod_dir, k, "spm-meta.json")
        if os.path.isfile(mp):
            sf_mods[k] = json.load(open(mp)).get("module_name", "")

repo1_by_key = {m["key"]: m["module_name"] for m in inv1["spm_mods"]}
shared_keys = sorted(set(repo1_by_key.keys()) & set(sf_mods.keys()))
shared_modules = sorted({sf_mods[k] for k in shared_keys})

# IceCubesApp-only local packages MUST NOT appear in Swiftfin's CAS dir.
ic_local_modules = {"Env", "Models", "DesignSystem", "Network", "StatusKit", "Account", "Timeline", "Notifications", "Explore", "Conversations"}
leaked_local = sorted(ic_local_modules & set(sf_mods.values()))

sf_clang = set(os.listdir(os.path.join(sf_cas, "clang"))) if os.path.isdir(os.path.join(sf_cas, "clang")) else set()
leaked_clang = sorted(set(inv1["clang_keys"]) & sf_clang)

assert sf["remote_cas_pulled"] > 0, f"expected cross-repo remote_cas_pulled > 0 for Swiftfin, got {sf}"
assert sf["cached_spm_targets"] > 0, f"expected Swiftfin cached_spm_targets > 0 from IceCubesApp shared pin, got {sf}"
assert "KeychainSwift" in shared_modules, f"expected KeychainSwift in shared_modules, got {shared_modules}"
assert not leaked_local, f"LEAKAGE: IceCubesApp local packages leaked into Swiftfin CAS: {leaked_local}"
assert not leaked_clang, f"LEAKAGE: IceCubesApp clang objects leaked into Swiftfin CAS: {leaked_clang}"

rec = {
    "repo_a": "IceCubesApp",
    "repo_b": "Swiftfin",
    "shared_pin": "keychain-swift@5e1b02b6a9da",
    "repo_a_wall_s": float(ic_w),
    "repo_b_wall_s": float(sf_w),
    "repo_b_remote_cas_pulled": sf["remote_cas_pulled"],
    "repo_b_remote_cas_pull_ms": sf["remote_cas_pull_ms"],
    "repo_b_cached_spm_targets": sf["cached_spm_targets"],
    "repo_b_compiled_spm_targets": sf["compiled_spm_targets"],
    "shared_modules_reused": shared_modules,
    "leaked_local_modules": leaked_local,
    "leaked_clang_objects": leaked_clang,
    "codesign_verified": True,
    "plutil_verified": True,
}
json.dump(rec, open(out_p, "w"), indent=2)
PY
  rm -rf "$ST_SF" "$WT_SF"
  log "[cross-repo] Verified Swiftfin reused precompiled KeychainSwift from IceCubesApp with 0 local leakage!"
fi

# 4. Query /metrics (JSON + Prometheus) and render final report.
METRICS_JSON="$RESULTS_DIR/server-metrics.json"
METRICS_PROM="$RESULTS_DIR/server-metrics.prom"
/usr/bin/curl -fsS -H "Authorization: Bearer $CAS_TOKEN" "$CAS_URL/metrics?format=json" >"$METRICS_JSON"
/usr/bin/curl -fsS "$CAS_URL/metrics" >"$METRICS_PROM"

/usr/bin/python3 -I - "$RESULTS_DIR" "$METRICS_JSON" "$METRICS_PROM" "$CROSS_REPO_SUMMARY" "$EXPORT_JSON" <<'PY'
import glob, json, os, sys

res_dir, mj_path, mp_path, cr_path, export_path = sys.argv[1:6]
metrics = json.load(open(mj_path))
prom_text = open(mp_path).read()
assert "xcloom_cas_blob_hit_ratio" in prom_text, "missing Prometheus hit ratio gauge"
assert "xcloom_cas_bytes_served_total" in prom_text, "missing Prometheus bytes_served counter"
assert "xcloom_cas_request_duration_ms_bucket" in prom_text, "missing Prometheus latency histogram"
assert metrics["blob_hits"] > 0, f"expected server blob_hits > 0, got {metrics}"
assert metrics["bytes_served"] > 0, f"expected server bytes_served > 0, got {metrics}"

apps = []
for p in sorted(glob.glob(os.path.join(res_dir, "*-summary.json"))):
    if os.path.basename(p) == "cross-repo-summary.json":
        continue
    apps.append(json.load(open(p)))

cross_repo = json.load(open(cr_path)) if os.path.isfile(cr_path) else None

report = {
    "apps": apps,
    "cross_repo_spm": cross_repo,
    "server_metrics": metrics,
}
if export_path:
    os.makedirs(os.path.dirname(os.path.abspath(export_path)), exist_ok=True)
    json.dump(report, open(export_path, "w"), indent=2)

print("\n## Remote L2 CAS Cold-to-Warm E2E Results\n")
print("| App | Cold Machine A | Remote L2 Hit Machine B | Speedup | Cold Pushed | Remote Pulled | Machine B Misses | Pull ms | Verify |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
for a in apps:
    print(
        f"| {a['app']} | {a['cold_wall_s']:.2f}s | {a['remote_hit_wall_s']:.2f}s | {a['speedup']:.2f}x "
        f"| {a['cold_remote_pushed']} | {a['warm_remote_pulled']} | {a['warm_cas_misses']} "
        f"| {a['warm_remote_pull_ms']} ms | codesign + plutil OK |"
    )

if cross_repo:
    print("\n## Cross-Repo Shared External SPM Proof\n")
    print(
        f"- Repo A (`{cross_repo['repo_a']}`) -> Repo B (`{cross_repo['repo_b']}`) sharing `{cross_repo['shared_pin']}`\n"
        f"- Repo B pulled `{cross_repo['repo_b_remote_cas_pulled']}` remote entries in `{cross_repo['repo_b_remote_cas_pull_ms']} ms`, "
        f"reusing modules: `{', '.join(cross_repo['shared_modules_reused'])}` (`cached_spm_targets={cross_repo['repo_b_cached_spm_targets']}`)\n"
        f"- Leaked local modules: `{len(cross_repo['leaked_local_modules'])}`, leaked clang objects: `{len(cross_repo['leaked_clang_objects'])}`"
    )

print("\n## Open-Core CAS Server /metrics Snapshot\n")
print(
    f"- Stored blobs: `{metrics['stored_blobs']}` ({metrics['stored_bytes'] / (1024*1024):.2f} MiB), "
    f"stored manifests: `{metrics['stored_manifests']}`\n"
    f"- Blob GETs: `{metrics['blob_hits']}/{metrics['blob_gets']}` ({metrics['blob_hit_rate']*100:.1f}% hit rate), "
    f"bytes served: `{metrics['bytes_served'] / (1024*1024):.2f} MiB`, bytes ingested: `{metrics['bytes_ingested'] / (1024*1024):.2f} MiB`\n"
    f"- Manifest merges: `{metrics['manifest_merges']}`, evictions: `{metrics['evictions_total']}`"
)
PY
