#!/usr/bin/env bash
# README claims covered by existing cargo test suites (no fixture generation here):
#   1. `850+` workspace tests in `~12s` (macOS) / `~3s` (Linux)  -> warm
#      `cargo test --workspace` wall time (debug profile, as the gate runs it) and
#      the summed "N passed" count. Run twice; the first run compiles, the second
#      is the warm number.
#   2. 5G E2EE: `66.7%` chunk hit, `20.8 MB/s`, 20/20 vectors -> the
#      crates/xcloom-sim/tests/differential_swift_e2ee.rs oracle in --release.
#      It compiles a Swift CryptoKit/Compression harness and talks to an in-process
#      relay over loopback HTTP/2. So the MB/s is a LOOPBACK number, not 5G, and
#      the dedup ratio is fixed by the payload shape (1.5 MiB = 3 x 512 KiB chunks,
#      a 1-byte edit misses 1 of 3 chunks).
#   3. `< 25ms` /xcloom/act: the only timed test is physical_device.rs, which talks to a
#      LOCAL MOCK DeviceRunner over loopback; the number is reported as such.
# Set BENCH_SKIP_WORKSPACE=1 to skip (1).
source "$(dirname "$0")/common.sh"
bench_header "cargo suites (workspace gate, E2EE oracle, act mock)"
cd "$REPO_ROOT" || exit 1

if [ "${BENCH_SKIP_WORKSPACE:-0}" != "1" ]; then
  cargo test --workspace >>"$BENCH_LOG" 2>&1 || say "ERROR workspace tests failed on the compile run (see $BENCH_LOG)"
  for i in 1 2 3; do
    out="$BENCH_TMP/ws-$i.log"
    s=$(python3 -I -c 'import time; print(time.time())')
    rc=0; cargo test --workspace >"$out" 2>&1 || rc=$?
    e=$(python3 -I -c 'import time; print(time.time())')
    n=$(awk '/^test result:/{for(i=1;i<=NF;i++) if($(i)=="passed;") s+=$(i-1)} END{print s+0}' "$out")
    f=$(awk '/^test result:/{for(i=1;i<=NF;i++) if($(i)=="failed;") s+=$(i-1)} END{print s+0}' "$out")
    ms=$(python3 -I -c "print(round(($e-$s)*1000))")
    say "RESULT workspace_tests.warm_run_$i wall_ms=$ms passed=$n failed=$f exit=$rc"
    echo "{\"name\":\"workspace_tests.warm_run_$i\",\"wall_ms\":$ms,\"passed\":$n,\"failed\":$f}" >>"$BENCH_RESULTS"
    cat "$out" >>"$BENCH_LOG"
  done
fi

out="$BENCH_TMP/e2ee.log"
rc=0
cargo test --release -p xcloom-sim --test differential_swift_e2ee -- --nocapture --test-threads=1 >"$out" 2>&1 || rc=$?
cat "$out" >>"$BENCH_LOG"
grep -E "\[differential-oracle\]|^test result:" "$out" | sed 's/^/  /' | tee -a "$BENCH_LOG" | head -20
say "RESULT e2ee_oracle.exit=$rc"

out="$BENCH_TMP/act.log"
rc=0
cargo test --release -p xcloom-sim --lib physical_device -- --nocapture >"$out" 2>&1 || rc=$?
cat "$out" >>"$BENCH_LOG"
grep -E "roundtrip|push_reload|test result:" "$out" | sed 's/^/  /' | head -10 | tee -a "$BENCH_LOG"
say "RESULT act_mock_tests.exit=$rc (loopback mock DeviceRunner, not a device)"
