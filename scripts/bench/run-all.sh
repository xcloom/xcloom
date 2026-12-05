#!/usr/bin/env bash
# Run every benchmark behind docs/claims-ledger.md and print a short summary.
#
#   bash scripts/bench/run-all.sh            # all benches (~5-10 min warm)
#   BENCH_ONLY="sign symbolicate" bash scripts/bench/run-all.sh
#   BENCH_RUNS=11 XCLOOM_BIN=/path/to/xcloom bash scripts/bench/run-all.sh
#
# macOS only for the Apple-tool comparisons (codesign, atos, ditto, xcrun clang).
# Fixtures are generated into a temporary directory and deleted afterwards.
# Results: $BENCH_OUT/results.jsonl (one JSON record per measurement) and
# $BENCH_OUT/bench.log (full output). Nothing here talks to App Store Connect,
# a remote cluster or a simulator.
set -uo pipefail
BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
export BENCH_OUT="${BENCH_OUT:-/tmp/xcloom-bench/$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$BENCH_OUT"
ALL="pack-ipa sign symbolicate xray-preflight scan canvas cargo-suites"
if [ -n "${BENCH_ONLY:-}" ]; then
  explicit=1
  TARGETS="$BENCH_ONLY"
else
  explicit=0
  TARGETS="$ALL"
fi
fail=0
for b in $TARGETS; do
  script="$BENCH_DIR/bench-$b.sh"
  if [ ! -f "$script" ]; then
    if [ "$explicit" -eq 1 ]; then
      echo "ERROR bench-$b.sh not found in $BENCH_DIR"
      fail=1
    else
      echo "[$b] SKIP bench-$b.sh not present in this checkout"
    fi
    continue
  fi
  if ! bash "$script" >"$BENCH_OUT/$b.out" 2>&1; then
    echo "ERROR bench-$b.sh exited non-zero (see $BENCH_OUT/$b.out)"
    fail=1
  fi
  grep -E "^(RESULT|ERROR|machine:)" "$BENCH_OUT/$b.out" | sed "s/^/[$b] /" || true
done
echo "results: $BENCH_OUT/results.jsonl  log: $BENCH_OUT/bench.log"
exit $fail
