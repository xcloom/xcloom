#!/usr/bin/env bash
# README claim: Canvas DAG fork & `iPhone Duo` fold `< 2ms` (APFS clonefile(2)).
# (CLI help for `canvas fork` says `< 50ms`; the only timing assertion in the tests,
#  canvas_dag_hot_reload.rs `cow_fork_fanout_layout_promote_and_confinement` covers behaviour; it no
#  longer asserts a wall-clock bound.)
#
# Measured, end-to-end CLI wall time (includes process start, graph load/save):
#   - `canvas fork` on a 1-file gitless directory (the test's shape)
#   - `canvas fork` on the 4,953-file / 78 MB git fixture repo (git worktree path)
#   - `canvas fold-toggle` on an iPhone Duo node (pure state change)
#   - `canvas graph` (read-only graph load)
# No simulator is booted: these commands only touch the fixture directory.
# Not measured: the in-process fork_node() call without CLI overhead.
source "$(dirname "$0")/common.sh"
bench_header "canvas DAG (fork / fold-toggle / graph)"
ensure_xcloom
make_xc_wrapper

S="$BENCH_TMP/small"; mkdir -p "$S/Sources"
printf 'struct ContentView { func title() -> String { "Hello" } }\n' >"$S/Sources/ContentView.swift"
R="$BENCH_TMP/repo"
python3 -I "$BENCH_DIR/fixtures.py" repo --out "$R" | tee -a "$BENCH_LOG"

"$XC" canvas init --repo "$S" >>"$BENCH_LOG" 2>&1 || die "canvas init (small) failed"
"$XC" canvas init --repo "$R" >>"$BENCH_LOG" 2>&1 || die "canvas init (repo) failed"
timeit canvas.fork_small_gitless -- "$XC" canvas fork --repo "$S" --json
timeit canvas.fork_4953_files_git -- "$XC" canvas fork --repo "$R" --json

"$XC" canvas duo-pair --repo "$S" --node root --json >"$BENCH_TMP/duo.json" 2>>"$BENCH_LOG" || die "duo-pair failed"
DUO="$(python3 -I -c 'import json,re,sys; s=open(sys.argv[1]).read(); m=re.findall(r"node-[0-9a-f]{8}", s); print(m[0] if m else "")' "$BENCH_TMP/duo.json")"
[ -n "$DUO" ] || die "could not find the iPhone Duo node id in duo-pair output"
timeit canvas.fold_toggle -- "$XC" canvas fold-toggle --repo "$S" --node "$DUO" --json
timeit canvas.graph_read -- "$XC" canvas graph --repo "$S"
timeit process.xcloom_version_floor -- "$XC" --version
