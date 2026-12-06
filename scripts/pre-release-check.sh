#!/usr/bin/env bash
# Fast pre-push preflight (~15s, zero Rust compile; macOS Bash 3.2 & Linux portable).
#
# Runs formatting, claims ledger, file-size, open-core boundaries, anti-fabrication,
# no-test-crashes, gitleaks secret scan, and dynamic local simulator UDID leak scan.
#
# Usage:
#   scripts/pre-release-check.sh [--skip-gitleaks] [-h|--help]
#
# Exit codes: 0 all checks passed, 1 check failure, 2 usage error.
set -euo pipefail

SKIP_GITLEAKS=0

usage() {
  cat <<'EOF'
Usage: scripts/pre-release-check.sh [--skip-gitleaks] [-h|--help]

Options:
  --skip-gitleaks   Explicitly skip the gitleaks secret scan (otherwise fail-closed if missing).
  -h, --help        Show this help text.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-gitleaks)
      SKIP_GITLEAKS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "pre-release-check: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$PATH:${HOME:-/tmp}/.cargo/bin:/opt/homebrew/bin"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-pre-release.XXXXXX")"
PIDS=()
cleanup() {
  local pid
  for pid in "${PIDS[@]+"${PIDS[@]}"}"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "${PIDS[@]+"${PIDS[@]}"}"; do
    if [ -n "$pid" ]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

START_EPOCH="$(python3 -I -c 'import time; print(f"{time.monotonic():.3f}")')"
PASSED=0
SKIPPED=0
FAILURES=0
FAILED_NAMES=""

run_step_bg() {
  local idx="$1"
  local label="$2"
  shift 2
  local step_start step_end step_dur log_file rc
  step_start="$(python3 -I -c 'import time; print(f"{time.monotonic():.3f}")')"
  log_file="$TMP_DIR/step-${idx}.log"
  set +e
  ( set -euo pipefail; "$@" ) >"$log_file" 2>&1
  rc=$?
  set -e
  step_end="$(python3 -I -c 'import time; print(f"{time.monotonic():.3f}")')"
  step_dur="$(python3 -I -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.2f}")' "$step_start" "$step_end")"
  printf '%s\n' "$rc" > "$TMP_DIR/step-${idx}.rc"
  printf '%s\n' "$step_dur" > "$TMP_DIR/step-${idx}.dur"
  printf '%s\n' "$label" > "$TMP_DIR/step-${idx}.label"
}

step_claims_ledger() {
  python3 -I scripts/check-claims-ledger.py \
    && python3 -I scripts/test_check_claims_ledger.py
}

step_opencore_boundaries() {
  if [ -d crates/xcloom-server ]; then
    python3 -I scripts/check-opencore-boundaries.py
  else
    python3 -I scripts/check-opencore-boundaries.py --oss-tree
  fi
}

stage_gitleaks_files() {
  local stage_dir="$1"
  python3 -I - "$REPO_ROOT" "$stage_dir" <<'PY'
import os
import shutil
import subprocess
import sys

repo_root, stage_dir = sys.argv[1], sys.argv[2]
os.makedirs(stage_dir, exist_ok=True)
proc = subprocess.run(
    ["git", "-C", repo_root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
    capture_output=True,
    check=True,
)
staged = 0
for raw in proc.stdout.split(b"\x00"):
    if not raw:
        continue
    rel = raw.decode("utf-8", errors="surrogateescape")
    parts = rel.split("/")
    if "node_modules" in parts or "target" in parts:
        continue
    src = os.path.join(repo_root, rel)
    if os.path.islink(src) or not os.path.isfile(src):
        continue
    dst = os.path.join(stage_dir, rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)
    staged += 1
if staged == 0:
    raise SystemExit("ERROR: 0 workspace files staged for gitleaks scan")
print(f"gitleaks: staged {staged} files")
PY
}

step_gitleaks() {
  if ! command -v gitleaks >/dev/null 2>&1; then
    echo "ERROR: gitleaks not found in PATH (install gitleaks or pass --skip-gitleaks explicitly)" >&2
    return 1
  fi
  local stage_dir="$TMP_DIR/gitleaks-stage"
  stage_gitleaks_files "$stage_dir" \
    && gitleaks detect --no-git --source "$stage_dir" --redact --no-banner
}

step_local_sim_udids() {
  python3 -I - "$REPO_ROOT" <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys

repo_root = sys.argv[1]
xcrun_bin = shutil.which("xcrun")
if xcrun_bin is None and sys.platform == "darwin":
    if os.path.isfile("/usr/bin/xcrun") and os.access("/usr/bin/xcrun", os.X_OK):
        xcrun_bin = "/usr/bin/xcrun"
if xcrun_bin is None:
    if sys.platform == "darwin":
        raise SystemExit("ERROR: `xcrun` not found on macOS; refusing to skip local simulator UDID scan")
    print("sim-udid-scan: xcrun unavailable on non-macOS; skipped (0 local simulator UDIDs)")
    sys.exit(0)

try:
    sim_proc = subprocess.run(
        [xcrun_bin, "simctl", "list", "devices", "-j"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
except (OSError, subprocess.TimeoutExpired) as exc:
    raise SystemExit(f"ERROR: `xcrun simctl list devices -j` failed: {exc}")

if sim_proc.returncode != 0:
    detail = (sim_proc.stderr or sim_proc.stdout).strip()[:400]
    raise SystemExit(
        f"ERROR: `xcrun simctl list devices -j` exited {sim_proc.returncode}: {detail}"
    )

try:
    data = json.loads(sim_proc.stdout)
except json.JSONDecodeError as exc:
    raise SystemExit(f"ERROR: invalid JSON from `xcrun simctl list devices -j`: {exc}")

if not isinstance(data, dict):
    raise SystemExit("ERROR: unexpected JSON root from `xcrun simctl list devices -j` (expected JSON object)")

devices = data.get("devices")
if not isinstance(devices, dict):
    raise SystemExit("ERROR: unexpected JSON shape from `xcrun simctl list devices -j`")

udids = sorted({
    dev["udid"].strip()
    for dev_list in devices.values()
    if isinstance(dev_list, list)
    for dev in dev_list
    if isinstance(dev, dict) and isinstance(dev.get("udid"), str) and dev["udid"].strip()
})

prefix8_set = set()
other_udids = []
for u in udids:
    if len(u) >= 9 and u[8] == "-" and all(c in "0123456789abcdefABCDEF" for c in u[:8]):
        prefix8_set.add(u[:8].upper())
    else:
        other_udids.append(u)

ls_proc = subprocess.run(
    ["git", "-C", repo_root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
    capture_output=True,
    check=True,
)

hex8_dash_re = re.compile(r"(?i)(?<![0-9a-f])([0-9a-f]{8})-")
other_patterns = [
    (u, re.compile(rf"(?i)(?<![0-9a-z]){re.escape(u)}(?![0-9a-z])"))
    for u in other_udids
]

inspected = 0
violations = []
for raw in ls_proc.stdout.split(b"\x00"):
    if not raw:
        continue
    rel = raw.decode("utf-8", errors="surrogateescape")
    parts = rel.split("/")
    if "node_modules" in parts or "target" in parts:
        continue
    full = os.path.join(repo_root, rel)
    if os.path.islink(full) or not os.path.isfile(full):
        continue
    with open(full, "rb") as fh:
        raw_bytes = fh.read()
    if b"\x00" in raw_bytes[:8192]:
        continue
    inspected += 1
    text = raw_bytes.decode("utf-8", errors="replace")
    matched_prefixes = (
        {m.group(1).upper() for m in hex8_dash_re.finditer(text)} & prefix8_set
        if prefix8_set
        else set()
    )
    text_lower = text.lower() if other_udids else ""
    matched_other = [u for u in other_udids if u.lower() in text_lower]
    if not matched_prefixes and not matched_other:
        continue
    rel_display = raw.decode("utf-8", errors="replace")
    for ln, line in enumerate(text.splitlines(), 1):
        seen = set()
        if matched_prefixes:
            for m in hex8_dash_re.finditer(line):
                pref = m.group(1).upper()
                if pref in matched_prefixes and pref not in seen:
                    seen.add(pref)
                    violations.append(f"{rel_display}:{ln}: local-sim-udid:{pref}-*")
        for u, pat in other_patterns:
            if pat.search(line):
                violations.append(f"{rel_display}:{ln}: local-sim-udid:{u[:8]}*")

if inspected == 0:
    raise SystemExit("ERROR: 0 workspace text files inspected during local simulator UDID scan")

print(
    f"sim-udid-scan: inspected {inspected} workspace text files against "
    f"{len(udids)} local simulator UDIDs; violations={len(violations)}"
)
if violations:
    for v in violations[:50]:
        print(f"ERROR: {v}", file=sys.stderr)
    raise SystemExit(1)
PY
}

# Run all read-only checks in parallel; collect results in deterministic order.
run_step_bg 1 "cargo fmt --all -- --check" cargo fmt --all -- --check & PIDS+=("$!")
run_step_bg 2 "claims ledger and tests" step_claims_ledger & PIDS+=("$!")
run_step_bg 3 "lint-file-size" python3 -I scripts/lint-file-size.py & PIDS+=("$!")
run_step_bg 4 "open-core boundaries" step_opencore_boundaries & PIDS+=("$!")
run_step_bg 5 "lint-no-fabricated-results" bash scripts/lint-no-fabricated-results.sh & PIDS+=("$!")
run_step_bg 6 "lint-no-test-crashes" bash scripts/lint-no-test-crashes.sh & PIDS+=("$!")
if [ "$SKIP_GITLEAKS" -eq 1 ]; then
  PIDS+=("")
else
  run_step_bg 7 "gitleaks secret scan" step_gitleaks & PIDS+=("$!")
fi
run_step_bg 8 "local simulator UDID scan" step_local_sim_udids & PIDS+=("$!")

for idx in 1 2 3 4 5 6 7 8; do
  if [ "$idx" -eq 7 ] && [ "$SKIP_GITLEAKS" -eq 1 ]; then
    echo "SKIP [7/8] gitleaks secret scan (--skip-gitleaks)"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi
  pid="${PIDS[$((idx - 1))]}"
  wait "$pid" || true
  rc="1"
  dur="?"
  label="step-${idx}"
  [ -f "$TMP_DIR/step-${idx}.rc" ] && rc="$(cat "$TMP_DIR/step-${idx}.rc")"
  [ -f "$TMP_DIR/step-${idx}.dur" ] && dur="$(cat "$TMP_DIR/step-${idx}.dur")"
  [ -f "$TMP_DIR/step-${idx}.label" ] && label="$(cat "$TMP_DIR/step-${idx}.label")"
  if [ "$rc" -eq 0 ]; then
    echo "PASS [${idx}/8] ${label} (${dur}s)"
    PASSED=$((PASSED + 1))
  else
    echo "FAIL [${idx}/8] ${label} (exit=${rc}, ${dur}s)" >&2
    [ -f "$TMP_DIR/step-${idx}.log" ] && cat "$TMP_DIR/step-${idx}.log" >&2
    FAILURES=$((FAILURES + 1))
    if [ -z "$FAILED_NAMES" ]; then
      FAILED_NAMES="$label"
    else
      FAILED_NAMES="${FAILED_NAMES}, ${label}"
    fi
  fi
done
PIDS=()

END_EPOCH="$(python3 -I -c 'import time; print(f"{time.monotonic():.3f}")')"
TOTAL_DUR="$(python3 -I -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.2f}")' "$START_EPOCH" "$END_EPOCH")"

if [ "$FAILURES" -ne 0 ]; then
  echo "PRE-RELEASE CHECK FAILED (${FAILURES} failed: ${FAILED_NAMES}; total ${TOTAL_DUR}s)" >&2
  exit 1
fi

if [ "$SKIPPED" -gt 0 ]; then
  echo "PRE-RELEASE CHECK PASS (${PASSED}/8 passed, ${SKIPPED} skipped in ${TOTAL_DUR}s)"
else
  echo "PRE-RELEASE CHECK PASS (${PASSED}/8 checks passed in ${TOTAL_DUR}s)"
fi
