#!/usr/bin/env bash
# README claim: Monorepo delta scan (`4,953` files, `78 MB`): `xcloom build`
# manifest diff `59ms` warm / `657ms` cold vs full tarball / `git archive` `~1,800ms`.
#
# Fixture: fixtures.py repo (4,953 files, ~78 MB: small .swift files + 6 binaries,
# one commit).
# Measured (all with a warm OS page cache; this script cannot drop the page cache
# because that needs root, so a true "cold" run is NOT reproduced):
#   - `xcloom build --local --scan-only --repo R --json` on the git repo
#     (uses the git index, so blob hashes come from git)
#   - the same on a copy without `.git` (every file is read and hashed)
#   - baseline `git archive HEAD > /dev/null` (full tarball of the same tree)
# `--scan-only` returns before any build, remote submission or upload.
source "$(dirname "$0")/common.sh"
bench_header "delta scan (build --scan-only)"
ensure_xcloom
make_xc_wrapper

R="$BENCH_TMP/repo"
python3 -I "$BENCH_DIR/fixtures.py" repo --out "$R" | tee -a "$BENCH_LOG"
G="$BENCH_TMP/gitless"
(cp -c -R "$R" "$G" 2>/dev/null || cp -R "$R" "$G"); rm -rf "$G/.git"

timeit scan.xcloom_git_index -- "$XC" build --local --scan-only --repo "$R" --json
timeit scan.xcloom_gitless_full_hash -- "$XC" build --local --scan-only --repo "$G" --json
timeit scan.git_archive_baseline -- /bin/sh -c "git -C '$R' archive HEAD > /dev/null"
say "scan output: $("$XC" build --local --scan-only --repo "$R" --json | tr -d '\n ' | head -c 200)"
