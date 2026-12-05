# shellcheck shell=bash
# Shared helpers for scripts/bench/*.sh. Source this file; do not run it.
#
# Environment knobs:
#   XCLOOM_BIN        prebuilt release `xcloom` binary (default: cargo build --release)
#   BENCH_OUT         results directory (default: /tmp/xcloom-bench/<timestamp>)
#   BENCH_RUNS        timed runs per measurement (default: 7)
#   BENCH_KEEP=1      keep generated fixtures (default: deleted on exit)
#
# Isolation: every `xcloom` invocation goes through `$XC` (see make_xc_wrapper),
# which runs it with an
# empty temporary HOME and a minimal environment, so no App Store Connect
# credentials, remote cluster config, or provisioning cache can be discovered
# and nothing outside the fixture directory is read or written.

set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/../.." && pwd)"
BENCH_RUNS="${BENCH_RUNS:-7}"
BENCH_OUT="${BENCH_OUT:-/tmp/xcloom-bench/$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$BENCH_OUT"
BENCH_RESULTS="$BENCH_OUT/results.jsonl"
BENCH_LOG="$BENCH_OUT/bench.log"
BENCH_TMP="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-bench-fixture.XXXXXX")"
BENCH_HOME="$BENCH_TMP/home"
mkdir -p "$BENCH_HOME"

bench_cleanup() {
  if [ "${BENCH_KEEP:-0}" != "1" ]; then rm -rf "$BENCH_TMP"; fi
}
trap bench_cleanup EXIT

log() { echo "$*" >>"$BENCH_LOG"; }
say() { echo "$*"; echo "$*" >>"$BENCH_LOG"; }
die() { say "ERROR $*"; exit 1; }

machine_info() {
  local model chip os xcode
  if [ "$(uname -s)" = "Darwin" ]; then
    model="$(sysctl -n hw.model 2>/dev/null || echo unknown)"
    chip="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
    os="macOS $(sw_vers -productVersion 2>/dev/null) ($(sw_vers -buildVersion 2>/dev/null))"
    xcode="$(xcodebuild -version 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"
  else
    model="$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || echo unknown)"
    chip="$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null | sed 's/^ *//')"
    os="$(uname -sr)"
    xcode="n/a"
  fi
  echo "machine: model=$model chip=\"$chip\" cores=$(getconf _NPROCESSORS_ONLN) os=\"$os\" xcode=\"$xcode\" rustc=\"$(rustc --version 2>/dev/null)\""
}

ensure_xcloom() {
  if [ -n "${XCLOOM_BIN:-}" ]; then
    [ -x "$XCLOOM_BIN" ] || die "XCLOOM_BIN=$XCLOOM_BIN is not executable"
  else
    say "building release xcloom (cargo build --release -p xcloom-cli)..."
    (cd "$REPO_ROOT" && cargo build --release -p xcloom-cli >>"$BENCH_LOG" 2>&1) \
      || die "cargo build --release failed (see $BENCH_LOG)"
    XCLOOM_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/xcloom"
  fi
  export XCLOOM_BIN
}

# timeit NAME [timeit.py options...] -- CMD...
timeit() {
  local name="$1"; shift
  python3 -I "$BENCH_DIR/timeit.py" --name "$name" --runs "$BENCH_RUNS" \
    --out "$BENCH_RESULTS" --log "$BENCH_LOG" "$@" | tee -a "$BENCH_LOG"
}

# Write the isolated-run wrapper (temporary HOME, no inherited secrets) as a
# script so timeit.py can exec it. Sets XC for the sourcing script.
make_xc_wrapper() {
  cat >"$BENCH_TMP/xc" <<EOF
#!/bin/sh
exec env -i HOME="$BENCH_HOME" PATH="/usr/bin:/bin:/usr/sbin:/sbin" TMPDIR="$BENCH_TMP" LANG=C XCLOOM_STATE_DIR="$BENCH_HOME/state" "$XCLOOM_BIN" "\$@"
EOF
  chmod +x "$BENCH_TMP/xc"
  # shellcheck disable=SC2034  # used by the scripts that source this file
  XC="$BENCH_TMP/xc"
}

bench_header() {
  say "== $1"
  say "$(machine_info)"
  say "results: $BENCH_RESULTS  log: $BENCH_LOG"
}
