#!/usr/bin/env bash
# Tiered test entry point for XCLoom. See docs/testing.md.
#
#   scripts/test-tier.sh T0                 # cargo test --workspace (<= 15 s)
#   scripts/test-tier.sh T1 [--fast]        # pre-commit: oracle tests, then fixture apps x L0-L2
#   scripts/test-tier.sh T1 --oracle-only   # only cargo test --workspace --features oracle-tests
#   scripts/test-tier.sh T1 --changed-from origin/main
#   scripts/test-tier.sh T2 --self-test     # nightly runner on local fixtures
#   scripts/test-tier.sh T2 --allow-third-party-code   # nightly corpus
#   scripts/test-tier.sh T3                 # device + App Store (env required)
#   scripts/test-tier.sh linux              # on a Linux host
#   scripts/test-tier.sh list               # fixtures and corpus apps
#
# Common flags: --json --fast --seed N --fraction F --apps a,b --levels L0,L1 --jobs N
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR test-tier: python3 not found (needs Python 3.9+, standard library only)"
  exit 2
fi
exec python3 "$here/e2e/tier.py" "$@"
