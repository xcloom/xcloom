#!/usr/bin/env bash
# Reproducible head-to-head warm-slot + shared-CAS benchmark on Dimillian/IceCubesApp (9efcb16e).
#
# Measures apples-to-apples wall time and SwiftCompile task counts across two clean git worktrees
# (WORKTREE_A, WORKTREE_B) with distinct terminal/agent session environment variables:
#   1. Plain xcodebuild cold build (WORKTREE_A)
#   2. Plain xcodebuild 1-file edit rebuild (WORKTREE_A)
#   3. xcloom xcodebuild cold slot-0 (WORKTREE_A, populates slot-0 + shared cas-l1)
#   4. xcloom xcodebuild warm slot-0 on fresh worktree (WORKTREE_B, different PWD/agent env)
#   5. xcloom xcodebuild 1-file edit rebuild on warm slot-0 (WORKTREE_B)
#   6. xcloom xcodebuild cold slot-1 (WORKTREE_B while slot-0 is held locked -> proves shared L1 CAS)
#   7. xcloom xcodebuild --status --json
#
# All runs share a pre-resolved `-clonedSourcePackagesDirPath` so GitHub network latency never
# biases plain xcodebuild or xcloom.

set -euo pipefail

XCLOOM_BIN="${XCLOOM_BIN:-xcloom}"
WORKTREE_A="${WORKTREE_A:?Set WORKTREE_A to first clean IceCubesApp worktree}"
WORKTREE_B="${WORKTREE_B:?Set WORKTREE_B to second clean IceCubesApp worktree}"
OUT_DIR="${OUT_DIR:-./icecubes-bench-results}"
BENCH_TMP="${BENCH_TMP:-$(mktemp -d "${TMPDIR:-/tmp}/xcloom-icecubes-bench.XXXXXX")}"
TARGET_SWIFT_REL="${TARGET_SWIFT_REL:-IceCubesApp/App/Tabs/Settings/AboutView.swift}"

mkdir -p "$OUT_DIR"
rm -rf "$BENCH_TMP"
mkdir -p "$BENCH_TMP"

SP_DIR="$BENCH_TMP/SourcePackages"
PLAIN_DD="$BENCH_TMP/plain-dd"
XCLOOM_CACHE="$BENCH_TMP/xcloom-cache"

XC_COMMON_ARGS=(
  -project IceCubesApp.xcodeproj
  -scheme IceCubesApp
  -destination "generic/platform=iOS Simulator"
  -clonedSourcePackagesDirPath "$SP_DIR"
  CODE_SIGNING_ALLOWED=NO
  COMPILER_INDEX_STORE_ENABLE=NO
  ONLY_ACTIVE_ARCH=YES
)

SLOT0_LOCK_PID=""
SLOT0_FIFO=""

restore_worktrees() {
  git -C "$WORKTREE_A" checkout -- "$TARGET_SWIFT_REL" 2>/dev/null || true
  git -C "$WORKTREE_B" checkout -- "$TARGET_SWIFT_REL" 2>/dev/null || true
  if [ -n "$SLOT0_LOCK_PID" ]; then
    kill "$SLOT0_LOCK_PID" 2>/dev/null || true
    wait "$SLOT0_LOCK_PID" 2>/dev/null || true
  fi
  if [ -n "$SLOT0_FIFO" ]; then
    rm -f "$SLOT0_FIFO"
  fi
}
trap restore_worktrees EXIT

restore_worktrees

echo "=== Host & Toolchain ===" | tee "$OUT_DIR/summary.txt"
{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host=$(sysctl -n hw.model) ($(sysctl -n machdep.cpu.brand_string))"
  echo "macos=$(sw_vers -productVersion) ($(sw_vers -buildVersion))"
  echo "xcode=$(xcodebuild -version | tr '\n' ' ')"
  echo "xcloom=$("$XCLOOM_BIN" --version)"
  echo "icecubes_commit=$(git -C "$WORKTREE_A" rev-parse HEAD)"
  echo "load_start=$(uptime)"
} | tee -a "$OUT_DIR/summary.txt"

echo ""
echo "[0/7] Pre-resolving SwiftPM packages once into $SP_DIR..."
(
  cd "$WORKTREE_A"
  xcodebuild -resolvePackageDependencies \
    -project IceCubesApp.xcodeproj \
    -scheme IceCubesApp \
    -clonedSourcePackagesDirPath "$SP_DIR" \
    >"$OUT_DIR/00-resolve.log" 2>&1
)

run_timed() {
  local label="$1"
  local logfile="$2"
  shift 2
  local t0 t1 secs swc rc
  t0=$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')
  set +e
  "$@" >"$logfile" 2>&1
  rc=$?
  set -e
  t1=$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')
  secs=$(python3 -c "print(f'{float($t1)-float($t0):.2f}')")
  swc=$(grep -cE '^(SwiftCompile |CompileSwift )' "$logfile" || true)
  printf "%-44s exit=%d  wall=%6ss  swift_compile_lines=%s\n" "$label" "$rc" "$secs" "$swc" | tee -a "$OUT_DIR/summary.txt"
  if [ "$rc" -ne 0 ]; then
    echo "FAILED ($label): tail of $logfile:" >&2
    tail -n 30 "$logfile" >&2
    return "$rc"
  fi
}

echo ""
echo "[1/7] Plain xcodebuild cold (WORKTREE_A)..."
run_timed "1_plain_xcodebuild_cold_a" "$OUT_DIR/01-plain-cold.log" \
  bash -c "cd '$WORKTREE_A' && TERM_SESSION_ID=plain-a CLAUDE_CODE_SESSION_ID=plain-a OLDPWD=/tmp/plain-a xcodebuild $(printf '%q ' "${XC_COMMON_ARGS[@]}") -derivedDataPath '$PLAIN_DD' build"

echo "[2/7] Plain xcodebuild 1-file edit (WORKTREE_A)..."
printf '\nprivate let _xcloomBenchPlainEdit = "plain-edit-1"\n' >> "$WORKTREE_A/$TARGET_SWIFT_REL"
run_timed "2_plain_xcodebuild_1file_edit_a" "$OUT_DIR/02-plain-edit.log" \
  bash -c "cd '$WORKTREE_A' && TERM_SESSION_ID=plain-a CLAUDE_CODE_SESSION_ID=plain-a OLDPWD=/tmp/plain-a xcodebuild $(printf '%q ' "${XC_COMMON_ARGS[@]}") -derivedDataPath '$PLAIN_DD' build"
git -C "$WORKTREE_A" checkout -- "$TARGET_SWIFT_REL"

echo "[3/7] xcloom xcodebuild cold slot-0 (WORKTREE_A)..."
run_timed "3_xcloom_xcodebuild_cold_slot0_a" "$OUT_DIR/03-xcloom-cold-slot0.log" \
  bash -c "cd '$WORKTREE_A' && XCLOOM_LOCAL_CACHE_DIR='$XCLOOM_CACHE' TERM_SESSION_ID=agent-a CLAUDE_CODE_SESSION_ID=sess-a OLDPWD=/tmp/agent-a '$XCLOOM_BIN' xcodebuild $(printf '%q ' "${XC_COMMON_ARGS[@]}") build"
grep '^xcloom:' "$OUT_DIR/03-xcloom-cold-slot0.log" | tee -a "$OUT_DIR/summary.txt" || true

echo "[4/7] xcloom xcodebuild warm slot-0 on fresh worktree (WORKTREE_B, new env)..."
run_timed "4_xcloom_xcodebuild_warm_slot0_fresh_wt_b" "$OUT_DIR/04-xcloom-warm-slot0-b.log" \
  bash -c "cd '$WORKTREE_B' && XCLOOM_LOCAL_CACHE_DIR='$XCLOOM_CACHE' TERM_SESSION_ID=agent-b CLAUDE_CODE_SESSION_ID=sess-b OLDPWD=/tmp/agent-b '$XCLOOM_BIN' xcodebuild $(printf '%q ' "${XC_COMMON_ARGS[@]}") build"
grep '^xcloom:' "$OUT_DIR/04-xcloom-warm-slot0-b.log" | tee -a "$OUT_DIR/summary.txt" || true

echo "[5/7] xcloom xcodebuild 1-file edit on warm slot-0 (WORKTREE_B)..."
printf '\nprivate let _xcloomBenchWarmEdit = "warm-edit-1"\n' >> "$WORKTREE_B/$TARGET_SWIFT_REL"
run_timed "5_xcloom_xcodebuild_1file_edit_slot0_b" "$OUT_DIR/05-xcloom-edit-slot0-b.log" \
  bash -c "cd '$WORKTREE_B' && XCLOOM_LOCAL_CACHE_DIR='$XCLOOM_CACHE' TERM_SESSION_ID=agent-c CLAUDE_CODE_SESSION_ID=sess-c OLDPWD=/tmp/agent-c '$XCLOOM_BIN' xcodebuild $(printf '%q ' "${XC_COMMON_ARGS[@]}") build"
grep '^xcloom:' "$OUT_DIR/05-xcloom-edit-slot0-b.log" | tee -a "$OUT_DIR/summary.txt" || true
git -C "$WORKTREE_B" checkout -- "$TARGET_SWIFT_REL"

echo "[6/7] xcloom xcodebuild --cas cold slot-1 (optional cross-slot CAS check via BENCH_INCLUDE_CAS_SLOT1=1)..."
if [ "${BENCH_INCLUDE_CAS_SLOT1:-0}" = "1" ]; then
  XCLOOM_CACHE_CAS="$BENCH_TMP/xcloom-cache-cas"
  run_timed "6a_xcloom_xcodebuild_cas_seed_slot0_a" "$OUT_DIR/06a-xcloom-cas-slot0-a.log" \
    bash -c "cd '$WORKTREE_A' && XCLOOM_LOCAL_CACHE_DIR='$XCLOOM_CACHE_CAS' TERM_SESSION_ID=cas-a CLAUDE_CODE_SESSION_ID=cas-a OLDPWD=/tmp/cas-a '$XCLOOM_BIN' xcodebuild --cas $(printf '%q ' "${XC_COMMON_ARGS[@]}") build"
  SLOT0_LOCK=$(find "$XCLOOM_CACHE_CAS/warm-slots" -name 'slot.lock' | grep 'slot-0/slot.lock' | head -n 1)
  if [ -n "$SLOT0_LOCK" ]; then
    SLOT0_FIFO="$BENCH_TMP/slot0-hold.fifo"
    mkfifo "$SLOT0_FIFO"
    python3 -c '
import fcntl, os, sys
f = open(sys.argv[1], "r+")
fcntl.flock(f, fcntl.LOCK_EX)
with open(sys.argv[2], "w") as r:
    r.write("LOCKED\n")
with open(sys.argv[3], "r") as wait_fifo:
    wait_fifo.read()
' "$SLOT0_LOCK" "$BENCH_TMP/slot0.ready" "$SLOT0_FIFO" &
    SLOT0_LOCK_PID=$!
    exec 9>"$SLOT0_FIFO"
    while [ ! -s "$BENCH_TMP/slot0.ready" ]; do :; done
    run_timed "6b_xcloom_xcodebuild_cas_cold_slot1_b" "$OUT_DIR/06b-xcloom-cas-cold-slot1-b.log" \
      bash -c "cd '$WORKTREE_B' && XCLOOM_LOCAL_CACHE_DIR='$XCLOOM_CACHE_CAS' TERM_SESSION_ID=cas-b CLAUDE_CODE_SESSION_ID=cas-b OLDPWD=/tmp/cas-b '$XCLOOM_BIN' xcodebuild --cas $(printf '%q ' "${XC_COMMON_ARGS[@]}") build"
    grep '^xcloom:' "$OUT_DIR/06b-xcloom-cas-cold-slot1-b.log" | tee -a "$OUT_DIR/summary.txt" || true
    exec 9>&-
    wait "$SLOT0_LOCK_PID" 2>/dev/null || true
    SLOT0_LOCK_PID=""
  else
    echo "WARN: slot-0/slot.lock not found under $XCLOOM_CACHE_CAS/warm-slots" | tee -a "$OUT_DIR/summary.txt"
  fi
fi

echo "[7/7] xcloom xcodebuild --status --json..."
XCLOOM_LOCAL_CACHE_DIR="$XCLOOM_CACHE" "$XCLOOM_BIN" xcodebuild --repo "$WORKTREE_A" --status --json >"$OUT_DIR/07-slot-status.json"
echo "load_end=$(uptime)" | tee -a "$OUT_DIR/summary.txt"
echo "=== DONE: $OUT_DIR/summary.txt ==="
