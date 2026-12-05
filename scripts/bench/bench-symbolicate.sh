#!/usr/bin/env bash
# README claim: `.dSYM` DWARF symbolication (`79 MB` `.dSYM`): `/usr/bin/atos`
# `467ms` per launch vs `xcloom symbolicate` `26ms`.
#
# Fixture: fixtures.py dsym (default ~78 MB .dSYM from 280k generated C functions
# compiled -g -O0 for macOS arm64) and 64 function addresses (+4) spread evenly.
#
# Same-scope comparison: one process launch each, same dSYM, same 64 addresses,
# same load address, output to /dev/null:
#   xcloom side : `xcloom symbolicate --dsym X.dSYM --addrs a,b,... --load-addr 0x100000000`
#   Apple side  : `atos -o X.dSYM/Contents/Resources/DWARF/X -l 0x100000000 a b ...`
# Both resolve function name + file:line. Not compared: inlined frames, .ips parsing
# (atos has no .ips mode), Swift demangling (the fixture is C).
# Agreement check: function names from both tools must match for every address.
source "$(dirname "$0")/common.sh"
bench_header "symbolicate (.dSYM, batch addresses)"
ensure_xcloom
make_xc_wrapper

D="$BENCH_TMP/dsym"
python3 -I "$BENCH_DIR/fixtures.py" dsym --out "$D" ${SYM_FIXTURE_ARGS:-} | tee -a "$BENCH_LOG"
ADDRS="$(tr '\n' ',' <"$D/addrs.txt" | sed 's/,$//')"
DWARF="$D/BenchSym.dSYM/Contents/Resources/DWARF/BenchSym"

timeit symbolicate.xcloom_64addrs -- "$XC" symbolicate --dsym "$D/BenchSym.dSYM" --addrs "$ADDRS" --load-addr 0x100000000
# shellcheck disable=SC2046
timeit symbolicate.apple_atos_64addrs -- atos -o "$DWARF" -l 0x100000000 $(cat "$D/addrs.txt")

"$XC" symbolicate --dsym "$D/BenchSym.dSYM" --addrs "$ADDRS" --load-addr 0x100000000 | awk '{print $1}' >"$BENCH_TMP/x.txt"
# shellcheck disable=SC2046
atos -o "$DWARF" -l 0x100000000 $(cat "$D/addrs.txt") | awk '{print $1}' >"$BENCH_TMP/a.txt"
if cmp -s "$BENCH_TMP/x.txt" "$BENCH_TMP/a.txt"; then
  say "RESULT symbolicate.agreement=pass ($(wc -l <"$BENCH_TMP/a.txt" | tr -d ' ') addresses)"
else
  say "ERROR symbolicate.agreement=fail function names differ between xcloom and atos"
fi
