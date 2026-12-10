#!/usr/bin/env bash
# XCLoom thin deterministic verification gate (macOS Bash 3.2 & Linux Bash portable).
# Enforces local/CI parity: base-branch governance immutability, workspace hygiene
# (zero .proptest-regressions, library [lib] doctest = false), repo lints, rustfmt,
# clippy, open-core check, pre-linked timed <= 35.0s workspace tests, skill check,
# xcloom verify checklist (canonical Rust checklist and anti-test-gaming diff check),
# UTF-16 privacy & gitleaks scans, and JSONL audit logging. Semantic checks (weakened
# assertions, T0 test cost, oracle scheduling) live in REVIEW.md and skills/verify/SKILL.md.
set -euo pipefail

MODE="${XCLOOM_VERIFY_MODE:-enforce}"
BASE="HEAD"
SESSION_ID="${XCLOOM_SESSION_ID:-${CLAUDE_SESSION_ID:-ppid-$PPID}}"
TEST_BUDGET_SECS="${XCLOOM_TEST_BUDGET_SECS:-35.0}"
LEDGER_PATH="${XCLOOM_VERIFY_LEDGER:-${HOME:-/tmp}/.cache/xcloom/verify-ledger.jsonl}"

usage() {
  cat <<'EOF'
Usage: scripts/verify-gate.sh [--mode observe|enforce] [--base <git-ref>] [--session-id <id>]

Options:
  --mode <observe|enforce>  observe exits 0 on check failures (records "warn");
                            enforce exits non-zero on check failures (default: enforce)
  --base <ref>              Base git ref for protected governance files and checklist checks (default: HEAD)
  --session-id <id>         Session identifier recorded in the JSONL audit ledger (default: $XCLOOM_SESSION_ID or ppid-$PPID)
  -h, --help                Show this help text

Environment overrides:
  XCLOOM_ALLOW_RULE_EDIT=1  Explicitly permit human-approved edits to REVIEW.md, reliability-checklist.json, or verify-gate.sh
  XCLOOM_BIN=<path>         Explicit path to the xcloom binary (defaults to $CARGO_TARGET_DIR/debug/xcloom or release/xcloom; missing binary fails closed in enforce mode and warns in observe mode)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)
      [ $# -ge 2 ] || { echo "verify-gate: --mode requires an argument" >&2; exit 2; }
      MODE="$2"
      shift 2
      ;;
    --mode=*)
      MODE="${1#--mode=}"
      shift
      ;;
    --base)
      [ $# -ge 2 ] || { echo "verify-gate: --base requires a git ref" >&2; exit 2; }
      BASE="$2"
      shift 2
      ;;
    --base=*)
      BASE="${1#--base=}"
      shift
      ;;
    --session-id)
      [ $# -ge 2 ] || { echo "verify-gate: --session-id requires a value" >&2; exit 2; }
      SESSION_ID="$2"
      shift 2
      ;;
    --session-id=*)
      SESSION_ID="${1#--session-id=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "verify-gate: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$MODE" != "observe" ] && [ "$MODE" != "enforce" ]; then
  echo "verify-gate: invalid --mode '$MODE' (expected 'observe' or 'enforce')" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${XCLOOM_REPO_ROOT:-}" ] && [ -d "${XCLOOM_REPO_ROOT}" ]; then
  REPO_ROOT="$(cd "${XCLOOM_REPO_ROOT}" && pwd)"
elif [ -f "$SCRIPT_DIR/../Cargo.toml" ] && { [ -d "$SCRIPT_DIR/../.git" ] || [ -f "$SCRIPT_DIR/../.git" ]; }; then
  REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
elif git rev-parse --show-toplevel >/dev/null 2>&1; then
  REPO_ROOT="$(git rev-parse --show-toplevel)"
else
  REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
fi
cd "$REPO_ROOT"

export PATH="$PATH:${HOME:-/tmp}/.cargo/bin:/opt/homebrew/bin"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
export CARGO_TARGET_DIR="$TARGET_DIR"

HEAD_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo "unborn")"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-verify-gate.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# Ensure ledger directory exists with 0700 permissions
LEDGER_DIR="$(dirname "$LEDGER_PATH")"
mkdir -p "$LEDGER_DIR"
chmod 700 "$LEDGER_DIR" 2>/dev/null || true

append_ledger() {
  local result_str="$1"
  local test_secs="$2"
  local failed_csv="$3"
  python3 - "$LEDGER_PATH" "$MODE" "$BASE" "$HEAD_SHA" "$SESSION_ID" "$result_str" "$test_secs" "$failed_csv" "${TEST_BINARIES_JSON:-}" <<'PY'
import datetime, json, os, sys

(
    ledger_path,
    mode,
    base_ref,
    head_sha,
    session_id,
    result_str,
    test_secs_s,
    failed_csv,
    binaries_json,
) = sys.argv[1:10]

failed_list = [x for x in failed_csv.split(",") if x]
rec = {
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "mode": mode,
    "base": base_ref,
    "head": head_sha,
    "session_id": session_id,
    "result": result_str,
    "test_seconds": round(float(test_secs_s), 3),
    "failed_checks": failed_list,
}
if binaries_json and os.path.isfile(binaries_json):
    with open(binaries_json, "r", encoding="utf-8") as fh:
        rec["slowest_test_binaries"] = json.load(fh)
line = json.dumps(rec, separators=(",", ":")) + "\n"
fd = os.open(ledger_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
with os.fdopen(fd, "a", encoding="utf-8") as fh:
    fh.write(line)
PY
}

FAILED_CHECKS=""
record_failure() {
  local check_name="$1"
  local detail="$2"
  echo "FAIL [$check_name]: $detail" >&2
  if [ -z "$FAILED_CHECKS" ]; then
    FAILED_CHECKS="$check_name"
  else
    FAILED_CHECKS="${FAILED_CHECKS},${check_name}"
  fi
}

validate_checklist_schema() {
  local checklist_file="$1"
  python3 - "$checklist_file" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
assert data.get("version") == 1, "checklist version != 1"
items = data.get("items")
assert isinstance(items, list) and len(items) >= 26, "expected >=26 checklist items"
req = {"id", "title", "path_patterns", "diff_patterns", "incident", "check_hint", "test_filter"}
for it in items:
    missing = req - set(it.keys())
    assert not missing, f"item {it.get('id')} missing {missing}"
PY
}

# 1. Verify base ref & enforce base-branch immutability on PROTECTED_GOVERNANCE_PATHS
PROTECTED_GOVERNANCE_PATHS=(
  "scripts/verify-gate.sh"
  ".github/workflows/ci.yml"
)

BASE_VALID=0
if ! git rev-parse --verify "${BASE}^{commit}" >/dev/null 2>&1; then
  record_failure "base_ref" "git ref '$BASE' does not resolve to a valid commit"
else
  BASE_VALID=1
  BASE_REVIEW_FILE="$TMP_DIR/base-REVIEW.md"
  BASE_CHECKLIST_FILE="$TMP_DIR/base-reliability-checklist.json"
  BASE_GATE_FILE="$TMP_DIR/base-verify-gate.sh"
  BASE_CI_YML_FILE="$TMP_DIR/base-ci.yml"

  check_protected_rule_file() {
    local rel_path="$1"
    local base_copy="$2"
    local check_key="$3"
    if git cat-file -e "${BASE}:${rel_path}" 2>/dev/null; then
      git show "${BASE}:${rel_path}" > "$base_copy"
      if [ ! -f "$REPO_ROOT/$rel_path" ]; then
        record_failure "$check_key" "working tree deleted '$rel_path' present on '$BASE'"
      elif ! cmp -s "$base_copy" "$REPO_ROOT/$rel_path"; then
        if [ "${XCLOOM_ALLOW_RULE_EDIT:-0}" = "1" ]; then
          echo "INFO [$check_key]: '$rel_path' modified relative to '$BASE' (permitted via XCLOOM_ALLOW_RULE_EDIT=1)"
        else
          record_failure "governance_tamper" "unapproved modification to protected governance file '$rel_path' relative to '$BASE' (set XCLOOM_ALLOW_RULE_EDIT=1 after human sign-off)"
        fi
      fi
    elif [ -s "$REPO_ROOT/$rel_path" ]; then
      cp "$REPO_ROOT/$rel_path" "$base_copy"
      echo "INFO [$check_key]: '${BASE}:${rel_path}' not yet committed; validated working-tree bootstrap '$rel_path'"
    else
      record_failure "$check_key" "missing '$rel_path' on both '$BASE' and working tree"
    fi
  }

  check_protected_rule_file "${PROTECTED_GOVERNANCE_PATHS[0]}" "$BASE_GATE_FILE" "base_verify_gate"
  check_protected_rule_file "${PROTECTED_GOVERNANCE_PATHS[1]}" "$BASE_CI_YML_FILE" "base_ci_yml"
  echo "PASS [base_rules]: verify-gate.sh and ci.yml verified"
fi

# 2. Fast workspace hygiene: zero leftover *.proptest-regressions files and [lib] doctest = false
if python3 - "$REPO_ROOT" > "$TMP_DIR/hygiene.out" <<'PY'
import glob, os, re, sys

repo_root = sys.argv[1]
skip = {
    ".git", "target", "node_modules", ".xcloom", ".velox",
    "DerivedData", ".build", "build", ".claude", ".agents", ".venv", "venv",
}
errors = []
for root, dirs, files in os.walk(repo_root):
    dirs[:] = [d for d in dirs if d not in skip]
    for f in files:
        if f.endswith(".proptest-regressions"):
            errors.append(f"leftover proptest regression file: {os.path.relpath(os.path.join(root, f), repo_root)}")

lib_count = 0
for cargo_toml in sorted(glob.glob(os.path.join(repo_root, "crates", "*", "Cargo.toml"))):
    crate_name = os.path.basename(os.path.dirname(cargo_toml))
    if crate_name == "xcloom-cli":
        continue
    lib_count += 1
    in_lib = False
    has_doctest_false = False
    with open(cargo_toml, "r", encoding="utf-8") as fh:
        for raw in fh:
            s = raw.split("#", 1)[0].strip()
            if s.startswith("["):
                in_lib = s == "[lib]"
            elif in_lib and re.fullmatch(r"doctest\s*=\s*false", s):
                has_doctest_false = True
                break
    if not has_doctest_false:
        errors.append(f"{crate_name}/Cargo.toml missing doctest = false under [lib]")

if lib_count == 0:
    errors.append("no library crates found under crates/*/Cargo.toml")
if errors:
    print("; ".join(errors[:15]))
    raise SystemExit(1)
print(f"0 .proptest-regressions files, {lib_count}/{lib_count} library crates doctest=false")
PY
then
  echo "PASS [workspace_hygiene]: $(cat "$TMP_DIR/hygiene.out")"
else
  record_failure "workspace_hygiene" "$(cat "$TMP_DIR/hygiene.out")"
fi

# 2b. Verify zero core-dumping crash triggers in tests/scripts
if bash "$REPO_ROOT/scripts/lint-no-test-crashes.sh" >"$TMP_DIR/no_crash.out" 2>&1; then
  echo "PASS [no_test_crashes]: $(cat "$TMP_DIR/no_crash.out")"
else
  record_failure "no_test_crashes" "$(cat "$TMP_DIR/no_crash.out")"
fi

# 2c. Verify benchmark claims-ledger drift check and its unit tests
if python3 -I "$REPO_ROOT/scripts/check-claims-ledger.py" >"$TMP_DIR/claims_ledger.out" 2>&1 \
  && python3 -I "$REPO_ROOT/scripts/test_check_claims_ledger.py" >>"$TMP_DIR/claims_ledger.out" 2>&1; then
  echo "PASS [claims_ledger]: $(head -n 1 "$TMP_DIR/claims_ledger.out")"
else
  record_failure "claims_ledger" "$(cat "$TMP_DIR/claims_ledger.out")"
fi

# 2d. Verify non-test Rust source files stay under the line limit
if python3 -I "$REPO_ROOT/scripts/lint-file-size.py" --root "$REPO_ROOT" >"$TMP_DIR/file_size.out" 2>&1; then
  echo "PASS [file_size_lint]: $(tail -n 1 "$TMP_DIR/file_size.out")"
else
  record_failure "file_size_lint" "$(cat "$TMP_DIR/file_size.out")"
fi

# 2e. Verify open-core crate dependency boundaries under --no-default-features
if python3 -I "$REPO_ROOT/scripts/check-opencore-boundaries.py" --root "$REPO_ROOT" --oss-tree >"$TMP_DIR/opencore_boundaries.out" 2>&1; then
  echo "PASS [opencore_boundaries]: $(tail -n 1 "$TMP_DIR/opencore_boundaries.out")"
else
  record_failure "opencore_boundaries" "$(cat "$TMP_DIR/opencore_boundaries.out")"
fi

# 2f. Verify anti-fabrication lint (parity with CI and release workflows)
if bash "$REPO_ROOT/scripts/lint-no-fabricated-results.sh" >"$TMP_DIR/no_fabricated.out" 2>&1; then
  echo "PASS [no_fabricated_results]: $(tail -n 1 "$TMP_DIR/no_fabricated.out")"
else
  record_failure "no_fabricated_results" "$(cat "$TMP_DIR/no_fabricated.out")"
fi

# 2h. Enforce canonical rustfmt formatting across the workspace
if cargo fmt --all -- --check >"$TMP_DIR/cargo_fmt.out" 2>&1; then
  echo "PASS [cargo_fmt]: workspace formatted cleanly"
else
  record_failure "cargo_fmt" "$(head -n 60 "$TMP_DIR/cargo_fmt.out")"
fi

# 3. Run cargo clippy --workspace --all-targets -- -D warnings
if cargo clippy --workspace --all-targets --quiet -- -D warnings; then
  echo "PASS [clippy]: 0 warnings across workspace"
else
  record_failure "clippy" "cargo clippy --workspace --all-targets -- -D warnings failed"
fi

# 3b. Verify open-core crates compile cleanly with --no-default-features
if cargo check -p xcloom-cli -p xcloom-worker -p xcloom-canvas -p xcloom-direct -p xcloom-edge-relay --no-default-features --all-targets --locked --quiet; then
  echo "PASS [opencore_compile]: open-core crates compile cleanly under --no-default-features"
else
  record_failure "opencore_compile" "cargo check -p xcloom-cli -p xcloom-worker -p xcloom-canvas -p xcloom-direct -p xcloom-edge-relay --no-default-features --all-targets --locked failed"
fi

# 4. Pre-link workspace tests outside the execution timer, then enforce <= 35.0s test execution budget.
# Restore outer `SDKROOT`/`CPATH`/`LIBRARY_PATH` inside `/usr/bin/python3` (`xcrun` shim injects them
# on macOS, which would otherwise invalidate `cc-rs` fingerprints) and strip `XCLOOM_ALLOW_RULE_EDIT`.
# The timed run reads cargo's `Running <target> (<binary>)` lines to time each test binary, prints
# every binary over 2.0s and the 5 slowest, and names them when the budget is exceeded.
OUTER_SDKROOT="${SDKROOT-__XCLOOM_UNSET__}"
OUTER_CPATH="${CPATH-__XCLOOM_UNSET__}"
OUTER_LIBRARY_PATH="${LIBRARY_PATH-__XCLOOM_UNSET__}"
TEST_SECS="0.0"
TEST_BINARIES_JSON="$TMP_DIR/test_binaries.json"
if ! env -u XCLOOM_ALLOW_RULE_EDIT cargo test --workspace --no-run --quiet; then
  record_failure "cargo_test" "cargo test --workspace --no-run failed to compile"
else
  env -u XCLOOM_ALLOW_RULE_EDIT cargo test --workspace --quiet -- --list >/dev/null 2>&1 || true
  for _helper in "$TARGET_DIR/debug/xcloom" "$TARGET_DIR/debug/xcloom-server"; do
    if [ -x "$_helper" ]; then
      "$_helper" --help >/dev/null 2>&1 || true
    fi
  done
  set +e
  mkdir -p "$TMP_DIR/test-cache"
  python3 - "$TEST_BUDGET_SECS" "$TMP_DIR/test_secs.out" "$OUTER_SDKROOT" "$OUTER_CPATH" "$OUTER_LIBRARY_PATH" "$TEST_BINARIES_JSON" "$TMP_DIR/test_slowest.out" "$TMP_DIR/test-cache" <<'PY'
import json, os, re, subprocess, sys, time

budget = float(sys.argv[1])
out_file = sys.argv[2]
binaries_json, slowest_file, test_cache_dir = sys.argv[6], sys.argv[7], sys.argv[8]
SLOW_BINARY_SECS = 2.0
child_env = dict(os.environ)
child_env.pop("XCLOOM_ALLOW_RULE_EDIT", None)
child_env["CARGO_TERM_COLOR"] = "never"
child_env["XCLOOM_CACHE_DIR"] = test_cache_dir
for key, val in (
    ("SDKROOT", sys.argv[3]),
    ("CPATH", sys.argv[4]),
    ("LIBRARY_PATH", sys.argv[5]),
):
    if val == "__XCLOOM_UNSET__":
        child_env.pop(key, None)
    else:
        child_env[key] = val

# `cargo test --workspace --no-fail-fast -- --quiet` keeps libtest's compact output and cargo's
# status lines on stderr, and runs every binary even after a failure so the timings are complete. Each `Running <target> (<path>)` or `Doc-tests <crate>` line starts the next binary, so
# the time between two of them is one binary's run time (everything was linked beforehand).
start_re = re.compile(r"^\s*(Running|Doc-tests)\s+(.*)$")
target_re = re.compile(r"^(.*?)\s+\((.*)\)$")
timings = []
current = None
t0 = time.monotonic()
proc = subprocess.Popen(
    ["cargo", "test", "--workspace", "--no-fail-fast", "--", "--quiet"],
    env=child_env,
    stderr=subprocess.PIPE,
    text=True,
    errors="replace",
)
for line in proc.stderr:
    sys.stderr.write(line)
    m = start_re.match(line.rstrip("\n"))
    if not m:
        continue
    now = time.monotonic()
    if current is not None:
        timings.append((current, now - current_t0))
    if m.group(1) == "Doc-tests":
        current = f"doc-tests {m.group(2).strip()}"
    else:
        tm = target_re.match(m.group(2).strip())
        if tm:
            stem = re.sub(r"-[0-9a-f]{16}$", "", os.path.basename(tm.group(2)))
            current = f"{stem} ({tm.group(1)})"
        else:
            current = m.group(2).strip()
    current_t0 = now
proc.wait()
elapsed = time.monotonic() - t0
if current is not None:
    timings.append((current, time.monotonic() - current_t0))

with open(out_file, "w", encoding="utf-8") as fh:
    fh.write(f"{elapsed:.3f}")
ranked = sorted(timings, key=lambda kv: -kv[1])
with open(binaries_json, "w", encoding="utf-8") as fh:
    json.dump([{"binary": name, "seconds": round(secs, 3)} for name, secs in ranked[:5]], fh)
slow = [(n, s) for n, s in ranked if s > SLOW_BINARY_SECS]
summary = ", ".join(f"{n} {s:.2f}s" for n, s in ranked[:5])
with open(slowest_file, "w", encoding="utf-8") as fh:
    fh.write(summary)
print(f"INFO [test_binaries]: {len(timings)} test binaries, {elapsed:.2f}s total; slowest 5: {summary}")
for name, secs in slow:
    print(f"SLOW [test_binary]: {secs:.2f}s {name} (> {SLOW_BINARY_SECS:.1f}s)")
if proc.returncode != 0:
    raise SystemExit(2)
if elapsed > budget:
    raise SystemExit(3)
PY
  TEST_RC=$?
  set -e
  if [ -f "$TMP_DIR/test_secs.out" ]; then
    TEST_SECS="$(cat "$TMP_DIR/test_secs.out")"
  fi
  TEST_SLOWEST=""
  if [ -f "$TMP_DIR/test_slowest.out" ]; then
    TEST_SLOWEST="$(cat "$TMP_DIR/test_slowest.out")"
  fi
  if [ "$TEST_RC" -eq 0 ]; then
    echo "PASS [cargo_test]: workspace tests passed in ${TEST_SECS}s (budget <= ${TEST_BUDGET_SECS}s)"
  elif [ "$TEST_RC" -eq 3 ]; then
    record_failure "test_budget" "cargo test --workspace execution took ${TEST_SECS}s, exceeding ${TEST_BUDGET_SECS}s budget; slowest test binaries: ${TEST_SLOWEST}"
  else
    record_failure "cargo_test" "cargo test --workspace failed after ${TEST_SECS}s"
  fi
fi

# 5. Skill line-budget check + `xcloom skill check` + `xcloom verify checklist` (fails closed in enforce mode if binary is missing)
if python3 - "$REPO_ROOT" > "$TMP_DIR/skill_static.out" <<'PY'
import os, sys

repo = sys.argv[1]
checks = [
    ("skills/xcloom/SKILL.md", 240),
    ("skills/verify/SKILL.md", 180),
]
errs = []
for rel, cap in checks:
    p = os.path.join(repo, rel)
    if not os.path.isfile(p):
        errs.append(f"missing {rel}")
        continue
    with open(p, "r", encoding="utf-8") as fh:
        n = sum(1 for _ in fh)
    if n > cap:
        errs.append(f"{rel} has {n} lines (exceeds <= {cap} limit)")
if errs:
    print("; ".join(errs))
    raise SystemExit(1)
PY
then
  echo "PASS [skill_line_budget]: SKILL.md line counts within limits"
else
  record_failure "skill_line_budget" "$(cat "$TMP_DIR/skill_static.out")"
fi

XCLOOM_CANDIDATE=""
XCLOOM_BIN_ERR=""
if [ -n "${XCLOOM_BIN:-}" ]; then
  if [ -f "${XCLOOM_BIN}" ] && [ -x "${XCLOOM_BIN}" ]; then
    XCLOOM_CANDIDATE="$XCLOOM_BIN"
  else
    XCLOOM_BIN_ERR="XCLOOM_BIN='$XCLOOM_BIN' does not exist or is not executable"
  fi
elif [ -f "$TARGET_DIR/debug/xcloom" ] && [ -x "$TARGET_DIR/debug/xcloom" ]; then
  XCLOOM_CANDIDATE="$TARGET_DIR/debug/xcloom"
elif [ -f "$TARGET_DIR/release/xcloom" ] && [ -x "$TARGET_DIR/release/xcloom" ]; then
  XCLOOM_CANDIDATE="$TARGET_DIR/release/xcloom"
else
  XCLOOM_BIN_ERR="xcloom binary not found (checked XCLOOM_BIN, '$TARGET_DIR/debug/xcloom', '$TARGET_DIR/release/xcloom'); build with 'cargo build -p xcloom-cli --bin xcloom' or set XCLOOM_BIN (use --mode observe for bootstrap runs)"
fi

if [ -z "$XCLOOM_CANDIDATE" ]; then
  record_failure "xcloom_skill_check" "cannot run 'xcloom skill check': $XCLOOM_BIN_ERR"
  if [ "$BASE_VALID" -eq 1 ]; then
    if [ -f "$REPO_ROOT/architecture/reliability-checklist.json" ]; then
      record_failure "xcloom_verify_checklist" "cannot run 'xcloom verify checklist': $XCLOOM_BIN_ERR"
    else
      echo "SKIP [xcloom_verify_checklist]: architecture/reliability-checklist.json not present in this checkout"
    fi
  fi
else
  if ! "$XCLOOM_CANDIDATE" skill --help >/dev/null 2>&1; then
    record_failure "xcloom_skill_check" "'$XCLOOM_CANDIDATE' does not support 'skill' subcommand (rebuild xcloom or check XCLOOM_BIN)"
  elif "$XCLOOM_CANDIDATE" skill check --repo "$REPO_ROOT" >/dev/null; then
    echo "PASS [xcloom_skill_check]: '$XCLOOM_CANDIDATE skill check --repo .' succeeded"
  else
    record_failure "xcloom_skill_check" "'$XCLOOM_CANDIDATE skill check --repo .' reported drift or invalid skill spec"
  fi

  if [ "$BASE_VALID" -eq 1 ]; then
    if [ ! -f "$REPO_ROOT/architecture/reliability-checklist.json" ]; then
      echo "SKIP [xcloom_verify_checklist]: architecture/reliability-checklist.json not present in this checkout"
    elif ! "$XCLOOM_CANDIDATE" verify --help >/dev/null 2>&1; then
      record_failure "xcloom_verify_checklist" "'$XCLOOM_CANDIDATE' does not support 'verify' subcommand (rebuild xcloom or check XCLOOM_BIN)"
    else
      CHECKLIST_ARGS=(verify checklist --repo "$REPO_ROOT" --base "$BASE")
      if [ "${XCLOOM_ALLOW_RULE_EDIT:-0}" = "1" ]; then
        CHECKLIST_ARGS+=(--allow-local-rules)
      fi
      if GIT_CONFIG_COUNT=2 \
         GIT_CONFIG_KEY_0=diff.mnemonicprefix GIT_CONFIG_VALUE_0=false \
         GIT_CONFIG_KEY_1=diff.noprefix GIT_CONFIG_VALUE_1=false \
         "$XCLOOM_CANDIDATE" "${CHECKLIST_ARGS[@]}" > "$TMP_DIR/verify_checklist.out" 2>&1; then
        echo "PASS [xcloom_verify_checklist]: '$XCLOOM_CANDIDATE verify checklist --base $BASE' succeeded"
      else
        CHECKLIST_SUMMARY="$(tr '\n' ' ' < "$TMP_DIR/verify_checklist.out" | cut -c1-240)"
        record_failure "xcloom_verify_checklist" "'$XCLOOM_CANDIDATE verify checklist --base $BASE' failed: $CHECKLIST_SUMMARY"
      fi
    fi
  fi
fi

# 6. Privacy scan across non-ignored repository files (UTF-16 aware, 32 MiB cap, word-boundary safe)
if python3 - "$REPO_ROOT" "${HOME:-}" "${XCLOOM_PRIVATE_WORDS_FILE:-${HOME:-/tmp}/.config/xcloom/private-words.txt}" "${XCLOOM_PRIVATE_REGEX:-}" > "$TMP_DIR/privacy.out" <<'PY'
import os, re, subprocess, sys

repo_root, home_dir, words_file, extra_regex = sys.argv[1:5]
proc = subprocess.run(
    ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
    cwd=repo_root,
    capture_output=True,
    text=True,
    check=True,
)
rel_files = [
    f
    for f in proc.stdout.splitlines()
    if f
    and not f.startswith("crates/xcloom-canvas/ui/node_modules/")
    and "/node_modules/" not in f
]

word_matchers = []
if words_file and os.path.isfile(words_file):
    with open(words_file, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            w = line.strip()
            if not w or w.startswith("#"):
                continue
            w_low = w.lower()
            # Use ASCII alphanumeric word boundaries for identifier-like words to prevent substring false positives
            if re.fullmatch(r"[a-z0-9_-]+", w_low):
                pat = re.compile(rf"(?<![a-z0-9]){re.escape(w_low)}(?![a-z0-9])", re.IGNORECASE)
                word_matchers.append(("regex", pat))
            else:
                word_matchers.append(("substr", w_low))

extra_re = re.compile(extra_regex, re.IGNORECASE) if extra_regex else None
vol_re = re.compile(r"/" + "Volumes" + r"/[A-Za-z0-9._-]+/")
home_norm = home_dir.rstrip("/") if home_dir else ""
home_prefix = (
    (home_norm + "/")
    if (home_norm and home_norm not in ("", "/", "/root", "/tmp", "/Users/runner", "/home/runner"))
    else ""
)


def decode_text_or_none(raw: bytes):
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe\x00\x00"):
        return raw[4:].decode("utf-32-le", errors="replace")
    if raw.startswith(b"\x00\x00\xfe\xff"):
        return raw[4:].decode("utf-32-be", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    sample = raw[:8192]
    if b"\x00" in sample:
        # Check BOM-less ASCII UTF-16LE / UTF-16BE (common in Apple .strings)
        if len(sample) >= 8 and len(sample) % 2 == 0:
            even_nuls = sum(1 for b in sample[0::2] if b == 0)
            odd_nuls = sum(1 for b in sample[1::2] if b == 0)
            half = len(sample) // 2
            if odd_nuls >= int(half * 0.6) and even_nuls == 0:
                return raw.decode("utf-16-le", errors="replace")
            if even_nuls >= int(half * 0.6) and odd_nuls == 0:
                return raw.decode("utf-16-be", errors="replace")
        return None
    return raw.decode("utf-8", errors="replace")


MAX_SCAN_BYTES = 32 * 1024 * 1024
hits = []
scanned = 0
for rel in rel_files:
    full = os.path.join(repo_root, rel)
    if os.path.islink(full) or not os.path.isfile(full):
        continue
    try:
        with open(full, "rb") as bf:
            raw = bf.read(MAX_SCAN_BYTES)
        txt = decode_text_or_none(raw)
        if txt is None:
            continue
    except Exception:
        continue
    scanned += 1
    low = txt.lower()
    if home_prefix and home_prefix.lower() in low:
        hits.append(f"{rel}: contains host HOME path")
    if vol_re.search(txt):
        hits.append(f"{rel}: contains workstation mount path")
    for kind, matcher in word_matchers:
        if kind == "regex":
            if matcher.search(txt):
                hits.append(f"{rel}: matched private word list entry")
                break
        else:
            if matcher in low:
                hits.append(f"{rel}: matched private word list entry")
                break
    if extra_re and extra_re.search(txt):
        hits.append(f"{rel}: matched XCLOOM_PRIVATE_REGEX")

if scanned == 0:
    print("privacy scan inspected 0 files")
    raise SystemExit(1)
if hits:
    print("; ".join(hits[:10]))
    raise SystemExit(1)
regex_state = "on" if extra_re else "off"
print(f"{scanned} files scanned, {len(word_matchers)} private words, regex={regex_state}")
PY
then
  echo "PASS [privacy_grep]: 0 private word or workstation path leaks ($(cat "$TMP_DIR/privacy.out"))"
else
  record_failure "privacy_grep" "$(cat "$TMP_DIR/privacy.out")"
fi

# 7. Secret scan via gitleaks over tracked + non-ignored workspace files (excluding target/ & node_modules/)
if command -v gitleaks >/dev/null 2>&1; then
  GITLEAKS_STAGE="$TMP_DIR/gitleaks-src"
  python3 - "$REPO_ROOT" "$GITLEAKS_STAGE" <<'PY'
import os, shutil, subprocess, sys

repo_root, stage_dir = sys.argv[1], sys.argv[2]
os.makedirs(stage_dir, exist_ok=True)
proc = subprocess.run(
    ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
    cwd=repo_root,
    capture_output=True,
    text=True,
    check=True,
)
for rel in proc.stdout.splitlines():
    if not rel or "/node_modules/" in rel or rel.startswith("node_modules/"):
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
PY
  if gitleaks detect --no-git --source "$GITLEAKS_STAGE" --redact --no-banner >/dev/null 2>&1; then
    echo "PASS [gitleaks]: 0 secret leaks detected"
  else
    record_failure "gitleaks" "gitleaks detected potential secret material in workspace"
  fi
else
  echo "INFO [gitleaks]: gitleaks not installed; skipped"
fi

# 8. Finalize ledger & exit code per --mode
if [ -z "$FAILED_CHECKS" ]; then
  append_ledger "pass" "$TEST_SECS" ""
  echo "VERIFY GATE PASS (mode=$MODE, base=$BASE, test_seconds=${TEST_SECS}s)"
  exit 0
fi

if [ "$MODE" = "observe" ]; then
  append_ledger "warn" "$TEST_SECS" "$FAILED_CHECKS"
  echo "VERIFY GATE OBSERVE WARNINGS (failed_checks=$FAILED_CHECKS) — exiting 0 in observe mode"
  exit 0
fi

append_ledger "block" "$TEST_SECS" "$FAILED_CHECKS"
echo "VERIFY GATE BLOCKED (mode=enforce, failed_checks=$FAILED_CHECKS)" >&2
exit 1
