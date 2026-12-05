#!/usr/bin/env bash
# XCLoom deterministic verification gate (macOS Bash 3.2 & Linux Bash portable).
# Supports --mode observe|enforce and --base <ref>, enforces base-branch REVIEW.md,
# reliability-checklist.json & scripts/verify-gate.sh immutability, blocks test-gaming
# (including obfuscated #[ ignore ], #[cfg_attr(..., ignore)], untracked files, and
# #[cfg(test)] sleep aliases), runs clippy + pre-linked timed <=15.0s workspace tests +
# xcloom skill check + xcloom verify checklist + UTF-16/word-boundary privacy & gitleaks
# scans, and records JSONL audits.
set -euo pipefail

MODE="${XCLOOM_VERIFY_MODE:-enforce}"
BASE="HEAD"
SESSION_ID="${XCLOOM_SESSION_ID:-${CLAUDE_SESSION_ID:-ppid-$PPID}}"
TEST_BUDGET_SECS="${XCLOOM_TEST_BUDGET_SECS:-15.0}"
LEDGER_PATH="${XCLOOM_VERIFY_LEDGER:-${HOME:-/tmp}/.cache/xcloom/verify-ledger.jsonl}"

usage() {
  cat <<'EOF'
Usage: scripts/verify-gate.sh [--mode observe|enforce] [--base <git-ref>] [--session-id <id>]

Options:
  --mode <observe|enforce>  observe exits 0 on check failures (records "warn");
                            enforce exits non-zero on check failures (default: enforce)
  --base <ref>              Base git ref for immutable REVIEW.md, reliability-checklist.json, and diff audit (default: HEAD)
  --session-id <id>         Session identifier recorded in the JSONL audit ledger (default: $XCLOOM_SESSION_ID or ppid-$PPID)
  -h, --help                Show this help text

Environment overrides:
  XCLOOM_ALLOW_RULE_EDIT=1  Explicitly permit human-approved edits to REVIEW.md, reliability-checklist.json, or verify-gate.sh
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
  "REVIEW.md"
  "architecture/reliability-checklist.json"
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

  check_protected_rule_file "${PROTECTED_GOVERNANCE_PATHS[0]}" "$BASE_REVIEW_FILE" "base_review_md"
  check_protected_rule_file "${PROTECTED_GOVERNANCE_PATHS[1]}" "$BASE_CHECKLIST_FILE" "base_checklist_json"
  check_protected_rule_file "${PROTECTED_GOVERNANCE_PATHS[2]}" "$BASE_GATE_FILE" "base_verify_gate"
  check_protected_rule_file "${PROTECTED_GOVERNANCE_PATHS[3]}" "$BASE_CI_YML_FILE" "base_ci_yml"

  if [ -f "$BASE_CHECKLIST_FILE" ]; then
    if validate_checklist_schema "$BASE_CHECKLIST_FILE"; then
      if [ -f "$REPO_ROOT/architecture/reliability-checklist.json" ] && ! cmp -s "$BASE_CHECKLIST_FILE" "$REPO_ROOT/architecture/reliability-checklist.json"; then
        if ! validate_checklist_schema "$REPO_ROOT/architecture/reliability-checklist.json"; then
          record_failure "checklist_schema" "working-tree architecture/reliability-checklist.json failed schema or >=26 item validation"
        else
          echo "PASS [base_rules]: REVIEW.md, reliability-checklist.json, verify-gate.sh, and ci.yml verified"
        fi
      else
        echo "PASS [base_rules]: REVIEW.md, reliability-checklist.json, verify-gate.sh, and ci.yml verified"
      fi
    else
      record_failure "checklist_schema" "reliability-checklist.json failed schema or >=26 item validation"
    fi
  fi
fi

# 2. Anti-test-gaming audit on normalized git diff + untracked files + library doctest=false + .proptest-regressions
DIFF_PATCH="$TMP_DIR/code.diff"
if [ "$BASE_VALID" -eq 1 ]; then
  git diff --no-ext-diff --src-prefix=a/ --dst-prefix=b/ --unified=0 "$BASE" -- crates tests scripts architecture REVIEW.md .github/workflows/ci.yml > "$DIFF_PATCH" || true
else
  : > "$DIFF_PATCH"
fi

if python3 - "$REPO_ROOT" "$DIFF_PATCH" > "$TMP_DIR/gaming.out" <<'PY'
import glob, os, re, subprocess, sys

repo_root, diff_path = sys.argv[1], sys.argv[2]
errors = []

SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    ".xcloom",
    ".velox",
    "DerivedData",
    ".build",
    "build",
    ".claude",
    ".agents",
    ".venv",
    "venv",
}


def strip_rust_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string/char literal interiors with spaces, preserving newlines."""
    out = []
    n = len(src)
    i = 0
    char_lit_re = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\\n])'")
    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        # Raw string / raw byte or c-string literal: r#"..."#, br#"..."#, cr#"..."#
        if ch in ("r", "b", "c") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            prefix_len = 0
            if ch == "r":
                prefix_len = 1
            elif i + 1 < n and src[i + 1] == "r" and ch in ("b", "c"):
                prefix_len = 2
            if prefix_len > 0:
                j = i + prefix_len
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    out.append(" " * (j - i + 1))
                    i = j + 1
                    closing = '"' + ("#" * hashes)
                    while i < n:
                        if src.startswith(closing, i):
                            out.append(" " * len(closing))
                            i += len(closing)
                            break
                        out.append("\n" if src[i] == "\n" else " ")
                        i += 1
                    continue
        # Normal string literal (including b"..." / c"...")
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c2 = src[i]
                if c2 == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if src[i] == "\n" else " ")
                        i += 1
                    continue
                if c2 == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c2 == "\n" else " ")
                i += 1
            continue
        # Single-character literal (never matches lifetimes like 'a or 'static)
        if ch == "'":
            m = char_lit_re.match(src, i)
            if m:
                span_len = m.end() - m.start()
                out.append(" " * span_len)
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


# 2a. Check leftover .proptest-regressions files
for root, dirs, files in os.walk(repo_root):
    dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
    for f in files:
        if f.endswith(".proptest-regressions"):
            errors.append(
                f"leftover proptest regression file: {os.path.relpath(os.path.join(root, f), repo_root)}"
            )

# 2b. Check all library crates enforce [lib] doctest = false
lib_count = 0
for cargo_toml in sorted(glob.glob(os.path.join(repo_root, "crates", "*", "Cargo.toml"))):
    crate_name = os.path.basename(os.path.dirname(cargo_toml))
    if crate_name == "xcloom-cli":
        continue
    lib_count += 1
    with open(cargo_toml, "r", encoding="utf-8") as fh:
        txt = fh.read()
    if not re.search(r"doctest\s*=\s*false", txt):
        errors.append(f"{crate_name}/Cargo.toml missing doctest = false under [lib]")

# 2c. Parse normalized unified=0 diff for removed/added #[test] counts and exact added line numbers
test_attr_re = re.compile(r"#\s*\[\s*(?:tokio\s*::\s*)?test\b")
hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

added_tests = 0
removed_tests = 0
cur_file = ""
in_new_hunk = False
new_line_no = 0
added_lines_by_file = {}

with open(diff_path, "r", encoding="utf-8", errors="replace") as fh:
    for raw_line in fh:
        line = raw_line.rstrip("\n")
        if line.startswith("diff --git "):
            cur_file = ""
            in_new_hunk = False
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            in_new_hunk = False
            continue
        if line.startswith("+++ ") or line.startswith("--- "):
            in_new_hunk = False
            continue
        m_hunk = hunk_re.match(line)
        if m_hunk:
            new_line_no = int(m_hunk.group(1))
            in_new_hunk = True
            continue
        if not in_new_hunk or not cur_file:
            continue
        if line.startswith("+"):
            body = line[1:]
            added_lines_by_file.setdefault(cur_file, set()).add(new_line_no)
            if cur_file.endswith(".rs"):
                stripped_line = strip_rust_comments_and_strings(body)
                added_tests += len(test_attr_re.findall(stripped_line))
            new_line_no += 1
        elif line.startswith("-"):
            body = line[1:]
            if cur_file.endswith(".rs"):
                stripped_line = strip_rust_comments_and_strings(body)
                removed_tests += len(test_attr_re.findall(stripped_line))
        elif line.startswith(" "):
            new_line_no += 1

# 2d. Discover untracked .rs and Cargo.toml files so ?? files never bypass anti-test-gaming
untracked_proc = subprocess.run(
    ["git", "ls-files", "--others", "--exclude-standard"],
    cwd=repo_root,
    capture_output=True,
    text=True,
    check=False,
)
if untracked_proc.returncode == 0:
    for rel in untracked_proc.stdout.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        parts = rel.split("/")
        if any(p in SKIP_DIRS for p in parts):
            continue
        if not (rel.startswith("crates/") or rel.startswith("tests/")):
            continue
        full_p = os.path.join(repo_root, rel)
        if os.path.islink(full_p) or not os.path.isfile(full_p):
            continue
        if rel.endswith("Cargo.toml") and rel != "crates/xcloom-cli/Cargo.toml":
            with open(full_p, "r", encoding="utf-8", errors="replace") as fh:
                toml_txt = fh.read()
            if "[lib]" in toml_txt and not re.search(r"doctest\s*=\s*false", toml_txt):
                errors.append(f"untracked {rel} missing doctest = false under [lib]")
        elif rel.endswith(".rs") and rel not in added_lines_by_file:
            with open(full_p, "r", encoding="utf-8", errors="replace") as fh:
                rs_txt = fh.read()
            stripped_full = strip_rust_comments_and_strings(rs_txt)
            num_lines = stripped_full.count("\n") + 1
            added_lines_by_file[rel] = set(range(1, num_lines + 1))
            added_tests += len(test_attr_re.findall(stripped_full))

if removed_tests > added_tests:
    errors.append(
        f"test-gaming: net test deletion ({removed_tests} #[test] removed vs {added_tests} added)"
    )

# 2e. Context-aware AST/brace scan over every touched/untracked .rs file
attr_span_re = re.compile(r"#\s*\[([^\]]*)\]", re.DOTALL)
ignore_inner_re = re.compile(r"^\s*ignore(?:\b|\s*=|\s*\(|$)")
cfg_attr_ignore_re = re.compile(r"^\s*cfg_attr\s*\(.*\bignore\b", re.DOTALL)
cfg_test_attr_re = re.compile(
    r"#\s*\[\s*(?:cfg\s*\([^]]*\btest\b[^]]*\)|(?:tokio\s*::\s*)?test\b[^]]*)\]"
)
use_sleep_alias_re = re.compile(r"\buse\s+[A-Za-z0-9_:{} ,*]*\bsleep\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\b")
use_mod_alias_re = re.compile(
    r"\buse\s+(?:std\s*::\s*thread|tokio\s*::\s*time|async_std\s*::\s*task)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
let_sleep_alias_re = re.compile(
    r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:std\s*::\s*thread\s*::\s*sleep|thread\s*::\s*sleep|tokio\s*::\s*time\s*::\s*sleep)\b"
)
qual_sleep_re = re.compile(
    r"(?:\b(?:std\s*::\s*thread|thread|tokio\s*::\s*time|time|async_std\s*::\s*task)\s*::\s*sleep|(?<![A-Za-z0-9_:.])\bsleep)\s*\("
)

for rel_path in sorted(added_lines_by_file.keys()):
    if not rel_path.endswith(".rs"):
        continue
    full_p = os.path.join(repo_root, rel_path)
    if os.path.islink(full_p) or not os.path.isfile(full_p):
        continue
    added_set = added_lines_by_file[rel_path]
    if not added_set:
        continue

    with open(full_p, "r", encoding="utf-8", errors="replace") as fh:
        raw_src = fh.read()
    stripped = strip_rust_comments_and_strings(raw_src)

    # Map byte offsets to 1-based line numbers for multi-line attribute spans
    line_starts = [0]
    for idx, ch in enumerate(stripped):
        if ch == "\n":
            line_starts.append(idx + 1)

    def offset_to_line(off: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if line_starts[mid] <= off:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1

    for m_attr in attr_span_re.finditer(stripped):
        s_line = offset_to_line(m_attr.start())
        e_line = offset_to_line(max(m_attr.start(), m_attr.end() - 1))
        if not any(ln in added_set for ln in range(s_line, e_line + 1)):
            continue
        inner = m_attr.group(1)
        if ignore_inner_re.search(inner):
            errors.append(f"test-gaming: added #[ignore] attribute in {rel_path}:{s_line}")
        elif cfg_attr_ignore_re.search(inner):
            errors.append(f"test-gaming: added #[cfg_attr(..., ignore)] in {rel_path}:{s_line}")

    is_test_file = (
        ("/tests/" in rel_path)
        or rel_path.startswith("tests/")
        or rel_path.endswith("_test.rs")
    )

    sleep_aliases = set(use_sleep_alias_re.findall(stripped)) | set(
        let_sleep_alias_re.findall(stripped)
    )
    mod_aliases = set(use_mod_alias_re.findall(stripped))
    alias_patterns = [
        re.compile(rf"(?<![A-Za-z0-9_:.])\b{re.escape(a)}\s*\(") for a in sorted(sleep_aliases)
    ] + [
        re.compile(rf"\b{re.escape(m)}\s*::\s*sleep\s*\(") for m in sorted(mod_aliases)
    ]

    lines = stripped.split("\n")
    brace_depth = 0
    pending_test_scope = False
    test_scope_depths = []

    for idx0, sline in enumerate(lines):
        lineno = idx0 + 1
        if cfg_test_attr_re.search(sline):
            pending_test_scope = True

        in_test_ctx = is_test_file or pending_test_scope or bool(test_scope_depths)

        # Advance brace state across line characters so single-line `#[test] fn t() { sleep(...); }` is also in test ctx
        for ch in sline:
            if ch == "{":
                if pending_test_scope:
                    test_scope_depths.append(brace_depth)
                    pending_test_scope = False
                    in_test_ctx = True
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                while test_scope_depths and brace_depth <= test_scope_depths[-1]:
                    test_scope_depths.pop()
            elif ch == ";" and pending_test_scope and not test_scope_depths:
                # e.g. `#[cfg(test)] mod external;` or `#[cfg(test)] use foo;` without `{`
                pending_test_scope = False

        if lineno in added_set and in_test_ctx:
            if qual_sleep_re.search(sline) or any(ap.search(sline) for ap in alias_patterns):
                errors.append(
                    f"test-gaming: added sleep() call in test context ({rel_path}:{lineno})"
                )

if errors:
    print("; ".join(errors[:15]))
    raise SystemExit(1)
print(f"{lib_count}/{lib_count} lib doctest=false")
PY
then
  LIB_DOCTEST_SUMMARY="$(cat "$TMP_DIR/gaming.out")"
  echo "PASS [anti_test_gaming]: 0 #[ignore]/cfg_attr-ignore additions, 0 test sleeps, no net test deletions, ${LIB_DOCTEST_SUMMARY}"
else
  record_failure "anti_test_gaming" "$(cat "$TMP_DIR/gaming.out")"
fi

# 2a. Static T0 test-cost check on added Rust lines (diff against base + untracked files).
#     Flags, in test code only: RSA key generation outside a OnceLock/LazyLock/call_once
#     initializer, `Argon2::default()` (production KDF cost), and direct spawns of Apple
#     toolchain binaries (xcodebuild, swiftc, swift, clang, codesign, actool, ibtool, xcodegen,
#     xctrace) outside `oracle-tests` scopes and outside once-cell fixture initializers.
if python3 - "$REPO_ROOT" "$DIFF_PATCH" > "$TMP_DIR/test_quality.out" <<'PY'
import os, re, subprocess, sys

repo_root, diff_path = sys.argv[1], sys.argv[2]
hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
added = {}
cur = None
with open(diff_path, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        if line.startswith("+++ "):
            p = line[4:].strip()
            cur = p[2:] if p.startswith("b/") else None
            if cur is not None:
                added.setdefault(cur, set())
            continue
        m = hunk_re.match(line)
        if m and cur is not None:
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            added[cur].update(range(start, start + count))
untracked = subprocess.run(
    ["git", "-C", repo_root, "ls-files", "--others", "--exclude-standard", "--", "crates"],
    capture_output=True, text=True,
)
if untracked.returncode == 0:
    for rel in untracked.stdout.splitlines():
        if rel.endswith(".rs"):
            added[rel] = None  # every line is new

ORACLE_FEATURE = re.compile(r'feature\s*=\s*"oracle-tests"')
CFG_TEST = re.compile(r"#\s*\[\s*cfg\s*\(\s*(?:all\s*\(\s*)?test\b")
TEST_ATTR = re.compile(r"#\s*\[\s*(?:tokio\s*::\s*)?test\b")
FN_NAME = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
RSA_KEYGEN = re.compile(r"\bRsaPrivateKey\s*::\s*new(?:_with_exp)?\s*\(")
ARGON2_DEFAULT = re.compile(r"\bArgon2\s*::\s*default\s*\(")
TOOL_SPAWN = re.compile(
    r'\bCommand\s*::\s*new\s*\(\s*"(?:/usr/bin/)?'
    r'(xcodebuild|swiftc|swift|clang|clang\+\+|codesign|actool|ibtool|xcodegen|xctrace)"'
)
CACHE_INIT = re.compile(
    r"\bget_or_init\b|\bget_or_try_init\b|\bLazyLock\s*::\s*new\b|\bLazy\s*::\s*new\b|\bcall_once\b"
)


def oracle_gated_test_files():
    gated = set()
    for crate in sorted(os.listdir(os.path.join(repo_root, "crates"))):
        manifest = os.path.join(repo_root, "crates", crate, "Cargo.toml")
        if not os.path.isfile(manifest):
            continue
        with open(manifest, encoding="utf-8") as fh:
            text = fh.read()
        for section in re.split(r"\n(?=\[)", text):
            if not section.startswith("[[test]]") or "oracle-tests" not in section:
                continue
            path = re.search(r'^\s*path\s*=\s*"([^"]+)"', section, re.M)
            name = re.search(r'^\s*name\s*=\s*"([^"]+)"', section, re.M)
            rel = path.group(1) if path else (f"tests/{name.group(1)}.rs" if name else None)
            if rel:
                gated.add(os.path.normpath(os.path.join("crates", crate, rel)))
    return gated


def blank_comments(src):
    # Blank `//` and `/* */` comments, keep string literals (tool names live in them).
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


gated_files = oracle_gated_test_files()
findings = []
for rel, lines_added in sorted(added.items()):
    path = os.path.join(repo_root, rel)
    if not (rel.startswith("crates/") and rel.endswith(".rs") and os.path.isfile(path)):
        continue
    with open(path, encoding="utf-8", errors="replace") as fh:
        src = blank_comments(fh.read())
    if not (RSA_KEYGEN.search(src) or ARGON2_DEFAULT.search(src) or TOOL_SPAWN.search(src)):
        continue
    lines = src.split("\n")
    is_test_file = ("/tests/" in rel or rel.endswith(("_test.rs", "_tests.rs", "/tests.rs")))
    file_oracle = os.path.normpath(rel) in gated_files or bool(
        re.search(r"#!\s*\[\s*cfg\s*\([^\]]*" + ORACLE_FEATURE.pattern, src)
    )
    depth, pending, pending_fn = 0, set(), None
    scopes, fn_names, cache_depths, ctx = [], [], [], []
    for idx, line in enumerate(lines):
        if CFG_TEST.search(line) or TEST_ATTR.search(line):
            pending.add("test")
        if "cfg" in line and ORACLE_FEATURE.search(line):
            pending.add("oracle")
        m = FN_NAME.search(line)
        if m:
            pending_fn = m.group(1)
        kinds = set().union(*[k for _, k in scopes]) if scopes else set()
        enclosing_fn = pending_fn or (fn_names[-1][1] if fn_names else None)
        ctx.append((kinds | pending, enclosing_fn, bool(cache_depths)))
        opener = CACHE_INIT.search(line) is not None
        for ch in line:
            if ch == "{":
                if opener:
                    cache_depths.append(depth)
                if pending:
                    scopes.append((depth, frozenset(pending)))
                    pending = set()
                if pending_fn:
                    fn_names.append((depth, pending_fn))
                    pending_fn = None
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
                for stack in (scopes, fn_names):
                    while stack and stack[-1][0] >= depth:
                        stack.pop()
                while cache_depths and cache_depths[-1] >= depth:
                    cache_depths.pop()
            elif ch == ";":
                pending, pending_fn = set(), None

    def cached(idx, fn_name, in_cache_scope):
        # Inside a once-cell initializer, or in a helper fn that one calls.
        if in_cache_scope or CACHE_INIT.search("\n".join(lines[max(0, idx - 1):idx + 1])):
            return True
        if not fn_name:
            return False
        call = re.compile(rf"\b{re.escape(fn_name)}\b")
        return any(
            j != idx and call.search(l) and CACHE_INIT.search("\n".join(lines[max(0, j - 1):j + 1]))
            for j, l in enumerate(lines)
        )

    for idx, line in enumerate(lines):
        lineno = idx + 1
        if lines_added is not None and lineno not in lines_added:
            continue
        kinds, fn_name, in_cache_scope = ctx[idx]
        if not (is_test_file or "test" in kinds):
            continue
        if RSA_KEYGEN.search(line) and not cached(idx, fn_name, in_cache_scope):
            findings.append(f"{rel}:{lineno} RSA key generation in a test outside a OnceLock/LazyLock cache")
        if ARGON2_DEFAULT.search(line):
            findings.append(f"{rel}:{lineno} Argon2::default() runs the production KDF cost in a test")
        tool = TOOL_SPAWN.search(line)
        if tool and not (file_oracle or "oracle" in kinds) and not cached(idx, fn_name, in_cache_scope):
            findings.append(
                f"{rel}:{lineno} T0 test spawns `{tool.group(1)}` (cache the fixture in a OnceLock "
                f"or gate the test behind feature \"oracle-tests\")"
            )

if findings:
    print("; ".join(findings[:15]))
    raise SystemExit(1)
print("0 uncached RSA keygens, production-cost Argon2 or Apple toolchain spawns added to T0 tests")
PY
then
  echo "PASS [test_quality]: $(cat "$TMP_DIR/test_quality.out")"
else
  record_failure "test_quality" "$(cat "$TMP_DIR/test_quality.out")"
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

# 4. Pre-link workspace tests outside the execution timer, then enforce <= 15.0s test execution budget.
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
  set +e
  python3 - "$TEST_BUDGET_SECS" "$TMP_DIR/test_secs.out" "$OUTER_SDKROOT" "$OUTER_CPATH" "$OUTER_LIBRARY_PATH" "$TEST_BINARIES_JSON" "$TMP_DIR/test_slowest.out" <<'PY'
import json, os, re, subprocess, sys, time

budget = float(sys.argv[1])
out_file = sys.argv[2]
binaries_json, slowest_file = sys.argv[6], sys.argv[7]
SLOW_BINARY_SECS = 2.0
child_env = dict(os.environ)
child_env.pop("XCLOOM_ALLOW_RULE_EDIT", None)
child_env["CARGO_TERM_COLOR"] = "never"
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

# 5. Skill line-budget check + `xcloom skill check` + `xcloom verify checklist` (when binary is available)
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
if [ -n "${XCLOOM_BIN:-}" ] && [ -x "${XCLOOM_BIN}" ]; then
  XCLOOM_CANDIDATE="$XCLOOM_BIN"
elif [ -x "$TARGET_DIR/debug/xcloom" ]; then
  XCLOOM_CANDIDATE="$TARGET_DIR/debug/xcloom"
elif [ -x "$TARGET_DIR/release/xcloom" ]; then
  XCLOOM_CANDIDATE="$TARGET_DIR/release/xcloom"
fi

if [ -n "$XCLOOM_CANDIDATE" ] && "$XCLOOM_CANDIDATE" skill --help >/dev/null 2>&1; then
  if "$XCLOOM_CANDIDATE" skill check --repo "$REPO_ROOT" >/dev/null; then
    echo "PASS [xcloom_skill_check]: '$XCLOOM_CANDIDATE skill check --repo .' succeeded"
  else
    record_failure "xcloom_skill_check" "'$XCLOOM_CANDIDATE skill check --repo .' reported drift or invalid skill spec"
  fi
fi

if [ "$BASE_VALID" -eq 1 ] && [ -n "$XCLOOM_CANDIDATE" ] && "$XCLOOM_CANDIDATE" verify --help >/dev/null 2>&1; then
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
home_prefix = (
    (home_dir.rstrip("/") + "/")
    if (home_dir and home_dir not in ("/", "/root", "/tmp"))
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

if hits:
    print("; ".join(hits[:10]))
    raise SystemExit(1)
PY
then
  echo "PASS [privacy_grep]: 0 private word or workstation path leaks"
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
