#!/usr/bin/env bash
# lint-no-test-crashes.sh — prevent tests and test scripts from triggering real macOS
# crash reports (`.ips` files under ~/Library/Logs/DiagnosticReports and "quit unexpectedly"
# dialogs on the user's screen).
#
# Usage:
#   scripts/lint-no-test-crashes.sh [--root DIR]
#
# Exit codes: 0 clean, 1 findings, 2 usage error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --root)
      [ $# -ge 2 ] || { echo "lint-no-test-crashes: --root requires a directory" >&2; exit 2; }
      ROOT="$(cd "$2" && pwd)" || exit 2
      shift 2
      ;;
    -h|--help)
      sed -n '2,9p' "$0"
      exit 0
      ;;
    *)
      echo "lint-no-test-crashes: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

exec python3 - "$ROOT" <<'PY'
import os
import re
import sys

repo_root = sys.argv[1]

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
    "dist",
}

SKIP_REL_FILES = {
    "scripts/lint-no-test-crashes.sh",
}

# Core-dumping / crash-report-generating POSIX signals on macOS.
CRASH_KILL_RE = re.compile(
    r"\bkill\s+(?:-[sS]\s+|--signal[=\s]+|-)?"
    r"(?:(?:SIG)?(?:ABRT|SEGV|BUS|ILL|TRAP|QUIT)|6|11)(?![A-Za-z0-9_])"
)
# Only match `-6` / `-11` / `-ABRT` etc. (require a leading `-` or `-s`/`--signal` so `kill 6` PID isn't matched).
CRASH_KILL_STRICT_RE = re.compile(
    r"\bkill\s+(?:(?:-[sS]\s+|--signal[=\s]+)(?:SIG)?(?:ABRT|SEGV|BUS|ILL|TRAP|QUIT|6|11)"
    r"|-(?:(?:SIG)?(?:ABRT|SEGV|BUS|ILL|TRAP|QUIT)|6|11))(?![A-Za-z0-9_])"
)

CRASH_RAISE_RE = re.compile(
    r"(?:\braise\s*\(\s*(?:libc::)?SIG(?:ABRT|SEGV|BUS|ILL|TRAP|QUIT)\b"
    r"|\blibc\s*::\s*(?:kill|killpg|raise)\s*\([^;\n]*\bSIG(?:ABRT|SEGV|BUS|ILL|TRAP|QUIT)\b)"
)

DIRECT_ABORT_RE = re.compile(
    r"(?:\bstd\s*::\s*process\s*::\s*abort\s*\("
    r"|\blibc\s*::\s*abort\s*\("
    r"|\b__builtin_trap\s*\("
    r"|\bDarwin\s*\.\s*abort\s*\("
    r"|(?<![A-Za-z0-9_.:])\babort\s*\(\s*\))"
)

SIM_FATAL_RE = re.compile(r"\b(?:fatalError|preconditionFailure)\s*\(")

# Real host credential / Keychain paths must never be read or touched by tests.
REAL_HOST_CRED_RE = re.compile(
    r"(?:~[/\\]\.appstoreconnect\b"
    r"|(?:/Users/|/home/)[^\s\"']*\.appstoreconnect\b"
    r"|\bLibrary[/\\]Keychains\b"
    r"|\blogin\.keychain(?:-db)?\b)"
)
HOST_ASC_HOME_JOIN_RE = re.compile(
    r"(?:home_dir\s*\(\s*\)|std::env::var(?:_os)?\s*\(\s*\"HOME\"\s*\)|\$HOME|\$\{HOME\})[^\n]*\.appstoreconnect"
)

CFG_TEST_ATTR_RE = re.compile(
    r"#\s*\[\s*(?:cfg\s*\([^]]*\btest\b[^]]*\)|(?:tokio\s*::\s*)?test\b[^]]*)\]"
)

OPT_IN_ENV = "XCLOOM_ORACLE_ALLOW_REAL_CRASH"
OPT_IN_GUARD_RE = re.compile(
    r"(?:XCLOOM_ORACLE_ALLOW_REAL_CRASH|allowRealCrash|allow_real_crash)"
)


def strip_rust_comments_keep_strings(src: str) -> str:
    """Replace Rust line/block comments with spaces while preserving string literals and newlines."""
    out = []
    n = len(src)
    i = 0
    char_lit_re = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\\n])'")
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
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
        if ch in ("r", "b", "c") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            prefix_len = 1 if ch == "r" else (2 if i + 1 < n and src[i + 1] == "r" else 0)
            if prefix_len > 0:
                j = i + prefix_len
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    out.append(src[i : j + 1])
                    i = j + 1
                    closing = '"' + ("#" * hashes)
                    while i < n:
                        if src.startswith(closing, i):
                            out.append(closing)
                            i += len(closing)
                            break
                        out.append(src[i])
                        i += 1
                    continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c2 = src[i]
                out.append(c2)
                i += 1
                if c2 == "\\" and i < n:
                    out.append(src[i])
                    i += 1
                elif c2 == '"':
                    break
            continue
        if ch == "'":
            m = char_lit_re.match(src, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_rust_comments_and_strings(src: str) -> str:
    """Replace comments and string interiors with spaces for accurate brace-depth tracking."""
    out = []
    n = len(src)
    i = 0
    char_lit_re = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\\n])'")
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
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
        if ch in ("r", "b", "c") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            prefix_len = 1 if ch == "r" else (2 if i + 1 < n and src[i + 1] == "r" else 0)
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
        if ch == "'":
            m = char_lit_re.match(src, i)
            if m:
                out.append(" " * (m.end() - m.start()))
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def is_whole_test_rs(rel: str) -> bool:
    return (
        "/tests/" in rel
        or rel.startswith("tests/")
        or rel.endswith("_test.rs")
        or rel.endswith("_tests.rs")
        or os.path.basename(rel) == "tests.rs"
    )


def is_sim_harness_rs(rel: str) -> bool:
    base = os.path.basename(rel)
    return base.startswith("ios_sim_") or base.endswith("_oracle.rs")


def has_opt_in_guard(raw_lines, idx0: int, file_has_opt_in: bool) -> bool:
    if not file_has_opt_in:
        return False
    start = max(0, idx0 - 12)
    window = "\n".join(raw_lines[start : idx0 + 1])
    return bool(OPT_IN_GUARD_RE.search(window))


findings = []
scanned_files = 0
scanned_lines = 0


def check_line(rel: str, lineno: int, line_code: str, raw_line: str, raw_lines, file_has_opt_in: bool, sim_harness: bool):
    if CRASH_KILL_STRICT_RE.search(line_code):
        findings.append((
            "NCR001",
            rel,
            lineno,
            "core-dumping `kill` signal generates macOS `.ips` crash reports and user-facing crash dialogs; use `exit 1` or non-core-dumping `kill -USR1`/`kill -TERM`",
            raw_line.strip(),
        ))
    if CRASH_RAISE_RE.search(line_code):
        findings.append((
            "NCR002",
            rel,
            lineno,
            "raising a core-dumping signal in tests generates macOS `.ips` crash reports; use non-core-dumping signals or synthetic `.ips` fixtures",
            raw_line.strip(),
        ))
    if DIRECT_ABORT_RE.search(line_code):
        if not has_opt_in_guard(raw_lines, lineno - 1, file_has_opt_in):
            findings.append((
                "NCR003",
                rel,
                lineno,
                f"unguarded process abort/trap in test generates macOS `.ips` crash reports; gate simulator crash tests behind `{OPT_IN_ENV}=1` or use clean `_exit(n)`",
                raw_line.strip(),
            ))
    if sim_harness and SIM_FATAL_RE.search(line_code):
        if not has_opt_in_guard(raw_lines, lineno - 1, file_has_opt_in):
            findings.append((
                "NCR004",
                rel,
                lineno,
                f"unguarded Swift fatalError/preconditionFailure in simulator harness generates macOS `.ips` crash reports; gate behind `{OPT_IN_ENV}=1`",
                raw_line.strip(),
            ))
    if REAL_HOST_CRED_RE.search(line_code) or HOST_ASC_HOME_JOIN_RE.search(line_code):
        findings.append((
            "NCR005",
            rel,
            lineno,
            "test code must never reference real host `~/.appstoreconnect` or `Library/Keychains` credentials; isolate with a TempDir and synthetic test fixtures",
            raw_line.strip(),
        ))


def scan_rust_file(rel: str, full: str):
    global scanned_files, scanned_lines
    with open(full, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    scanned_files += 1
    raw_lines = raw.split("\n")
    code_with_strings = strip_rust_comments_keep_strings(raw).split("\n")
    structural = strip_rust_comments_and_strings(raw).split("\n")
    file_has_opt_in = OPT_IN_ENV in raw
    whole_test = is_whole_test_rs(rel)
    sim_harness = is_sim_harness_rs(rel)

    brace_depth = 0
    pending_test_scope = False
    test_scope_depths = []

    for idx0, sline in enumerate(structural):
        lineno = idx0 + 1
        if CFG_TEST_ATTR_RE.search(sline):
            pending_test_scope = True

        in_test_ctx = whole_test or pending_test_scope or bool(test_scope_depths)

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
                pending_test_scope = False

        if in_test_ctx:
            scanned_lines += 1
            check_line(
                rel,
                lineno,
                code_with_strings[idx0],
                raw_lines[idx0],
                raw_lines,
                file_has_opt_in,
                sim_harness,
            )


def scan_script_file(rel: str, full: str):
    global scanned_files, scanned_lines
    with open(full, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    scanned_files += 1
    raw_lines = raw.split("\n")
    file_has_opt_in = OPT_IN_ENV in raw
    ext = os.path.splitext(rel)[1].lower()
    for idx0, raw_line in enumerate(raw_lines):
        lineno = idx0 + 1
        stripped = raw_line.lstrip()
        if not stripped:
            continue
        if ext in (".sh", ".py") and stripped.startswith("#"):
            continue
        if ext in (".m", ".c", ".h", ".swift") and (
            stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
        ):
            continue
        scanned_lines += 1
        check_line(rel, lineno, raw_line, raw_line, raw_lines, file_has_opt_in, False)


for top in ("crates", "tests", "scripts"):
    top_dir = os.path.join(repo_root, top)
    if not os.path.isdir(top_dir):
        continue
    for cur_root, dirs, files in os.walk(top_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            full = os.path.join(cur_root, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, repo_root).replace(os.sep, "/")
            if rel in SKIP_REL_FILES:
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext == ".rs":
                scan_rust_file(rel, full)
            elif top in ("tests", "scripts") and ext in (".sh", ".py", ".m", ".c", ".swift"):
                scan_script_file(rel, full)

for rule, rel, lineno, reason, snippet in findings:
    print(f"ERROR {rule} {rel}:{lineno}: {reason} | {snippet[:180]}")

print(
    f"lint-no-test-crashes: scanned {scanned_files} files / {scanned_lines} test/script lines; errors={len(findings)}"
)
raise SystemExit(1 if findings else 0)
PY
