#!/usr/bin/env bash
# lint-no-fabricated-results.sh — flag product code paths that report success with
# made-up data (placeholder images, sample trees, constant telemetry, "ok" assumed when
# the answer is unknown, swallowed dispatch results, silent ad-hoc / example identities).
#
# Explicit entry point only: it is NOT wired into `cargo test --workspace`.
#
# Usage:
#   scripts/lint-no-fabricated-results.sh [--root DIR] [--allowlist FILE] [--log FILE] [--list-rules]
#
# Exit codes: 0 clean, 1 findings, 2 usage / allowlist format error.
#
# Output: a short summary on stdout; full details in a log file (path printed). Every
# finding line in the log starts with:
#   ERROR <RULE-ID> <file>:<line> <reason> | <trimmed source line>
# Unused allowlist entries are reported as `WARN unused-allowlist ...` (non-fatal).
#
# Scanned files:
#   - crates/*/src/**/*.rs            (product Rust, incl. embedded Swift/C/JS raw strings)
#   - crates/*/ui/src/**/*.{ts,tsx}   (embedded canvas studio sources; built dist/ is skipped)
#   - web/src/**/*.{ts,tsx}           (control-plane dashboard sources)
# Skipped as test code (heuristic, documented on purpose):
#   - any path containing /tests/ or /benches/ or /examples/ or /__tests__/, files named
#     tests.rs, *_test.rs, *_tests.rs, *.test.ts(x), *.spec.ts(x);
#   - out-of-line test modules: a file declared as `mod NAME;` (with optional `#[path = "..."]`)
#     right after a `#[cfg(test)]` / `#[cfg(all(test, ..))]` attribute (e.g.
#     `#[cfg(test)] mod regression_tests;` or `#[cfg(test)] #[path = "../foo_tests.rs"] mod tests;`)
#     is skipped, together with everything under its `NAME/` directory. The module file is resolved
#     the way rustc does: next to lib.rs / main.rs / mod.rs, else under the declaring file's stem.
#   - in .rs files: a `#[cfg(test)]` / `#[cfg(all(test, ..))]` / `#[test]` attribute followed by
#     `mod NAME {` or `fn ...` skips that item up to the closing `}` at the SAME indentation
#     (rustfmt invariant). Raw strings (r"..", r#".."#) inside the skipped region are tracked so a
#     column-0 `}` inside embedded Swift does not end the region early. An attribute followed by
#     a one-line item (`use ...;`) skips only that line.
#   - comment-only lines (`//`, `///`, `//!`, `/*`, ` * `).
# FAB001 matches identifiers and data keys, not prose: before FAB001 is checked, the contents of
# string literals that contain whitespace (error and log messages such as "must contain a
# `{udid}` placeholder") are blanked. Literals without whitespace ("placeholder.png",
# "sample_tree") are still matched, as are all identifiers.
#
# Allowlist (default scripts/lint-no-fabricated-results.allowlist), one entry per line:
#   RULE-ID|path|literal substring # reason: why this is legitimate
# RULE-ID may be `*`. path is repo-relative; a trailing `*` makes it a prefix match.
# The substring is a fixed string (not a regex) matched against the source line, so entries
# survive line-number drift. Entries without `# reason:` are rejected (exit 2).
#
# Requirements: bash 3.2+, find, awk (BSD awk / gawk / mawk), sort, date. No other deps.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ALLOWLIST=""
LOG="${XCLOOM_LINT_LOG:-}"
LIST_RULES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="$(cd "$2" && pwd)" || exit 2; shift 2 ;;
    --allowlist) ALLOWLIST="$2"; shift 2 ;;
    --log) LOG="$2"; shift 2 ;;
    --list-rules) LIST_RULES=1; shift ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "lint-no-fabricated-results: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

[ -n "$ALLOWLIST" ] || ALLOWLIST="$ROOT/scripts/lint-no-fabricated-results.allowlist"
if [ -z "$LOG" ]; then
  LOG_DIR="${TMPDIR:-/tmp}"
  LOG_DIR="${LOG_DIR%/}/xcloom-lint-fabricated"
  mkdir -p "$LOG_DIR" || exit 2
  LOG="$LOG_DIR/$(date +%Y%m%d-%H%M%S)-$$.log"
else
  mkdir -p "$(dirname "$LOG")" || exit 2
fi

# ---------------------------------------------------------------------------
# Rules: ID <TAB> applies-to (rs|ts|all) <TAB> ERE on the lower-cased line <TAB> reason
# Kept in one table so `--list-rules` and the report agree.
# ---------------------------------------------------------------------------
RULES_FILE="$(mktemp "${TMPDIR:-/tmp}/xcloom-lint-rules.XXXXXX")" || exit 2
trap 'rm -f "$RULES_FILE"' EXIT
cat > "$RULES_FILE" <<'RULES'
FAB001	all	(synthetic|placeholder|sample_?tree|fake_|_fake|fakes?[^a-z]|mock|dummy|demo_|_demo)	placeholder/sample/synthetic/fake data path: report "unavailable" instead of substituting made-up content
FAB002	all	(^|[^a-z_])(fps|hitch_ms|rss_bytes|rss_delta_bytes|rss_mb|phys_footprint_bytes|frame_ms)"?[[:space:]]*:[[:space:]]*(some\()?[[:space:]]*[0-9]	telemetry field initialised with a numeric literal (fabricated measurement)
FAB003	all	((fps|hitch|rss|footprint)[^;]*(unwrap_or(_else)?\((\|\|)?[[:space:]]*"?[0-9.]*[1-9]|\|\|[[:space:]]*[1-9]|\?\?[[:space:]]*[1-9]|:[[:space:]]*[1-9][0-9]*[[:space:]]*\}?[[:space:]]*fps)|"[0-9]+(\.[0-9]+)?[[:space:]]?(fps|ms)")	telemetry falls back to a constant when the real value is missing (fabricated measurement)
FAB004	all	("(ok|success|succeeded|ready|passed|valid|installed|reloaded)"[^;]*unwrap_or\(true\)|unwrap_or(_else)?\(.*"ok"[[:space:]]*:[[:space:]]*true)	success assumed when the peer's answer is missing or unparseable
FAB005	rs	passed:[[:space:]]*issues\.is_empty\(\)[[:space:]]*,?[[:space:]]*$	PASS derived only from "no issues" without requiring that anything was examined
FAB006	rs	let[[:space:]]+_[[:space:]]*=	result of a dispatch/install/launch/act/upload/reload discarded, caller may still report success
FAB007	rs	with_ack_timeout\(none\)	payload pushed without waiting for a device acknowledgement
FAB008	rs	(then_some|unwrap_or|unwrap_or_else)\([^)]*signingmaterial::adhoc	silent fallback to ad-hoc signing when no certificate was supplied
FAB009	all	unwrap_or(_else)?\([^)]*"(com\.example|example\.com)	fabricated example bundle identity used when the real one is missing
RULES

if [ "$LIST_RULES" = 1 ]; then
  awk -F'\t' '{printf "%s [%s] %s\n    /%s/\n", $1, $2, $4, $3}' "$RULES_FILE"
  exit 0
fi

if [ ! -f "$ALLOWLIST" ]; then
  echo "lint-no-fabricated-results: allowlist not found: $ALLOWLIST" >&2
  exit 2
fi

cd "$ROOT" || exit 2

# All rules, identifiers, and test-module markers are ASCII; LC_ALL=C avoids per-byte UTF-8
# decoding overhead in BSD awk and makes [a-z] / sort collation deterministic across platforms.
export LC_ALL=C

FILES_LIST="$(find crates -type f -name '*.rs' -path 'crates/*/src/*' 2>/dev/null;
  find crates/*/ui/src web/src -type f \( -name '*.ts' -o -name '*.tsx' \) 2>/dev/null)"
FILES_LIST="$(printf '%s\n' "$FILES_LIST" | awk 'NF' | grep -v -E '(/tests/|/benches/|/examples/|/__tests__/|/node_modules/|/dist/|(^|/)tests\.rs$|_test\.rs$|\.(test|spec)\.tsx?$)' | sort)"

# Out-of-line `#[cfg(test)] mod NAME;` (including `#[path = "..."]`) modules: print `<dir>/NAME.rs`
# and `<dir>/NAME/` (prefix) or the normalized `#[path = "..."]` target (resolved relative to
# the declaring file's parent directory `file_dir`, matching rustc).
RS_CANDIDATES=""
RS_FILES="$(printf '%s\n' "$FILES_LIST" | grep '\.rs$' || true)"
if [ -n "$RS_FILES" ]; then
  RS_CFG_FILES="$(printf '%s\n' "$RS_FILES" | tr '\n' '\0' | xargs -0 grep -l -F '#[cfg(' 2>/dev/null || true)"
  if [ -n "$RS_CFG_FILES" ]; then
    RS_CANDIDATES="$(printf '%s\n' "$RS_CFG_FILES" | tr '\n' '\0' | xargs -0 grep -l -E 'mod[[:space:]]' 2>/dev/null || true)"
  fi
fi
TEST_MODS=""
if [ -n "$RS_CANDIDATES" ]; then
TEST_MODS="$(printf '%s\n' "$RS_CANDIDATES" | awk '
function norm_path(p,   n, parts, i, sp, stk, out) {
  n = split(p, parts, "/")
  sp = 0
  for (i = 1; i <= n; i++) {
    if (parts[i] == "" || parts[i] == ".") continue
    if (parts[i] == ".." && sp > 0) { sp--; continue }
    stk[++sp] = parts[i]
  }
  out = ""
  for (i = 1; i <= sp; i++) out = (i == 1 ? stk[i] : out "/" stk[i])
  return out
}
{
  file = $0; pend = 0; mod_path = ""
  n = split(file, seg, "/"); base = seg[n]; file_dir = substr(file, 1, length(file) - length(base) - 1)
  dir = file_dir
  if (base != "lib.rs" && base != "main.rs" && base != "mod.rs") { stem = base; sub(/\.rs$/, "", stem); dir = dir "/" stem }
  while ((getline src < file) > 0) {
    if (index(src, "#[") > 0 && src ~ /^[[:space:]]*#\[/) {
      if (src ~ /^[[:space:]]*#\[cfg\((all\()?test[,)]/) { pend = 1 }
      if (index(src, "path") > 0 && src ~ /^[[:space:]]*#\[path[[:space:]]*=[[:space:]]*"[^"]+"/) {
        p = src; sub(/^.*#\[path[[:space:]]*=[[:space:]]*"/, "", p); sub(/".*$/, "", p)
        mod_path = p
      }
      continue
    }
    if (pend) {
      if (match(src, /^[[:space:]]*(pub(\([a-z]+\))?[[:space:]]+)?mod[[:space:]]+[A-Za-z0-9_]+[[:space:]]*;/)) {
        if (mod_path != "") {
          resolved = norm_path(file_dir "/" mod_path)
          print resolved
          if (resolved ~ /\/mod\.rs$/) { sub(/mod\.rs$/, "", resolved); print resolved }
        } else {
          name = src; sub(/^[[:space:]]*(pub(\([a-z]+\))?[[:space:]]+)?mod[[:space:]]+/, "", name); sub(/[[:space:]]*;.*$/, "", name)
          print dir "/" name ".rs"; print dir "/" name "/"
        }
      }
      pend = 0
    }
    if (mod_path != "") mod_path = ""
  }
  close(file)
}')"
fi
if [ -n "$TEST_MODS" ]; then
  FILES_LIST="$(printf '%s\n' "$FILES_LIST" | TEST_MODS="$TEST_MODS" awk '
    BEGIN { n = split(ENVIRON["TEST_MODS"], m, "\n") }
    { for (i = 1; i <= n; i++) { if (m[i] == "") continue
        if (substr(m[i], length(m[i])) == "/") { if (index($0, m[i]) == 1) next }
        else if ($0 == m[i]) next }
      print }')"
fi
NFILES="$(printf '%s\n' "$FILES_LIST" | awk 'NF' | wc -l | tr -d ' ')"

START_S="$(date +%s)"

# shellcheck disable=SC2086
printf '%s\n' "$FILES_LIST" | awk -v rules_file="$RULES_FILE" -v allow_file="$ALLOWLIST" -v log_file="$LOG" -v nfiles="$NFILES" '
function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
function indent_of(s,   t) { t = s; sub(/[^[:space:]].*$/, "", t); return t }
# Track Rust raw-string state across lines (only needed while skipping test regions).
function rawscan(s,   i, c, h, n, close_tok, p) {
  if (!inraw && (index(s, "\"") == 0 || index(s, "r") == 0)) return
  i = 1; n = length(s)
  while (i <= n) {
    if (inraw) {
      close_tok = "\"" rawh
      p = index(substr(s, i), close_tok)
      if (p == 0) return
      i += p - 1 + length(close_tok); inraw = 0; continue
    }
    c = substr(s, i, 1)
    if (c == "r" && (i == 1 || substr(s, i - 1, 1) !~ /[A-Za-z0-9_]/ || substr(s, i - 1, 1) == "b")) {
      h = ""; p = i + 1
      while (p <= n && substr(s, p, 1) == "#") { h = h "#"; p++ }
      if (p <= n && substr(s, p, 1) == "\"") { inraw = 1; rawh = h; i = p + 1; continue }
    }
    i++
  }
}
function allowed(rule, file, line,   k, hit) {
  hit = 0
  for (k = 1; k <= nallow; k++) {
    if (a_rule[k] != "*" && a_rule[k] != rule) continue
    if (a_pfx[k]) { if (index(file, a_path[k]) != 1) continue }
    else if (a_path[k] != file) continue
    if (index(line, a_sub[k]) == 0) continue
    a_used[k]++; hit = 1; break
  }
  return hit
}
function report(rule, file, ln, src) {
  if (allowed(rule, file, src)) { nallowed++; return }
  nerr++; per_rule[rule]++; per_file[file]++
  printf "ERROR %s %s:%d %s | %s\n", rule, file, ln, r_reason[rule], substr(trim(src), 1, 200) >> log_file
}
# Blank the contents of string literals that contain whitespace (prose: error/log messages), so
# FAB001 matches identifiers and data keys rather than words in messages. Double quotes in Rust;
# double and single quotes in TS. Escapes are honoured; an unterminated literal is kept as is.
function strip_prose_strings(s, kind,   out, i, n, c, j, q, body, esc) {
  out = ""; i = 1; n = length(s)
  while (i <= n) {
    c = substr(s, i, 1)
    if (c == "\"" || (kind == "ts" && c == "\047")) {
      q = c; j = i + 1; body = ""; esc = 0
      while (j <= n) {
        c = substr(s, j, 1)
        if (esc) { esc = 0 } else if (c == "\\") { esc = 1 } else if (c == q) break
        body = body c; j++
      }
      if (j > n) { out = out substr(s, i); break }
      out = out q ((body ~ /[[:space:]]/) ? "" : body) q
      i = j + 1; continue
    }
    out = out c; i++
  }
  return out
}
function check_line(file, ln, src, low, kind,   low1, k) {
  for (k = 1; k <= nrules; k++) {
    if (r_scope[k] != "all" && r_scope[k] != kind) continue
    if (r_id[k] == "FAB006") continue
    if (r_id[k] == "FAB001") {
      if (low ~ r_re[k]) {
        # FAB001 in TS/TSX: HTML `placeholder=` input hints and Tailwind `placeholder:` variants are UI
        # affordances, not substituted data.
        low1 = strip_prose_strings(low, kind)
        if (kind == "ts") gsub(/placeholder(=|:|\{)/, "", low1)
        if (low1 ~ r_re[k]) report(r_id[k], file, ln, src)
      }
      continue
    }
    if (low ~ r_re[k]) report(r_id[k], file, ln, src)
  }
}
# FAB006 needs the whole `let _ = ...;` statement (it often spans lines); it fires only when the
# discarded statement performs an outward action (HTTP send/post, install, launch, act, upload,
# push, reload, complete_*). Channel sends `tx.send(x)` and cleanup calls are not matched.
function fab006_eval(file, ln, stmt,   low) {
  low = tolower(stmt)
  if (low ~ /(\.send\(\)|\.post\(|install[a-z_]*\(|launch|\.act\(|upload[a-z_]*\(|push[a-z_]*\(|reload[a-z_]*\(|complete_[a-z_]*\()/) report("FAB006", file, ln, stmt)
}
BEGIN {
  FS = "\n"
  any_re_rs = ""; any_re_ts = ""
  while ((getline rl < rules_file) > 0) {
    split(rl, parts, "\t")
    nrules++
    r_id[nrules] = parts[1]; r_scope[nrules] = parts[2]; r_re[nrules] = parts[3]
    r_reason[parts[1]] = parts[4]
    if (parts[1] != "FAB006") {
      if (parts[2] == "all" || parts[2] == "rs") {
        any_re_rs = (any_re_rs == "" ? "(" parts[3] ")" : any_re_rs "|(" parts[3] ")")
      }
      if (parts[2] == "all" || parts[2] == "ts") {
        any_re_ts = (any_re_ts == "" ? "(" parts[3] ")" : any_re_ts "|(" parts[3] ")")
      }
    }
  }
  close(rules_file)
  bad_allow = 0
  while ((getline al < allow_file) > 0) {
    alno++
    t = trim(al)
    if (t == "" || substr(t, 1, 1) == "#") continue
    rp = index(al, " # reason:")
    if (rp == 0 || trim(substr(al, rp + 10)) == "") {
      printf "ALLOWLIST-FORMAT %s:%d missing \" # reason: <text>\": %s\n", allow_file, alno, al >> log_file
      bad_allow++; continue
    }
    spec = substr(al, 1, rp - 1)
    p1 = index(spec, "|"); rest = substr(spec, p1 + 1); p2 = index(rest, "|")
    if (p1 == 0 || p2 == 0) {
      printf "ALLOWLIST-FORMAT %s:%d expected RULE|path|substring # reason: ...: %s\n", allow_file, alno, al >> log_file
      bad_allow++; continue
    }
    nallow++
    a_rule[nallow] = trim(substr(spec, 1, p1 - 1))
    a_path[nallow] = trim(substr(rest, 1, p2 - 1))
    a_sub[nallow] = trim(substr(rest, p2 + 1))
    a_pfx[nallow] = 0
    if (substr(a_path[nallow], length(a_path[nallow]), 1) == "*") {
      a_pfx[nallow] = 1; a_path[nallow] = substr(a_path[nallow], 1, length(a_path[nallow]) - 1)
    }
    a_lineno[nallow] = alno; a_text[nallow] = al
  }
  close(allow_file)
}
{
  file = $0
  if (file == "") next
  kind = (file ~ /\.rs$/) ? "rs" : "ts"
  file_re = (kind == "rs") ? any_re_rs : any_re_ts
  ln = 0; skip = 0; pend = 0; inraw = 0; rawh = ""; let_active = 0
  while ((getline src < file) > 0) {
    ln++; nlines++
    if (kind == "rs") {
      if (skip) {
        if (inraw || (index(src, "\"") > 0 && index(src, "r") > 0)) rawscan(src)
        if (!inraw && src == skip_ind "}") skip = 0
        continue
      }
      if (index(src, "#[") > 0 && src ~ /^[[:space:]]*#\[(cfg\((all\()?test|test\])/) { pend = 1; continue }
      if (pend) {
        if (src ~ /^[[:space:]]*#\[/ || src ~ /^[[:space:]]*$/) continue
        pend = 0
        if (src ~ /^[[:space:]]*(pub(\([a-z]+\))?[[:space:]]+)?(mod|((async|unsafe|const)[[:space:]]+)*fn)[[:space:]]/ && src !~ /;[[:space:]]*$/) {
          if (src ~ /\{.*\}[[:space:]]*$/) continue   # one-line `fn x() { .. }` / `mod m {}`
          skip = 1; skip_ind = indent_of(src); inraw = 0
          if (index(src, "\"") > 0 && index(src, "r") > 0) rawscan(src)
          continue
        }
        continue
      }
    }
    if (src ~ /^[[:space:]]*(\/\/|\/\*|\*)/) continue
    low = tolower(src)
    if (file_re != "" && low ~ file_re) check_line(file, ln, src, low, kind)
    if (kind == "rs") {
      if (let_active) {
        let_stmt = let_stmt " " trim(src); let_lines++
        if (src ~ /;[[:space:]]*$/ || let_lines >= 15) { fab006_eval(file, let_ln, let_stmt); let_active = 0 }
      } else if (index(low, "let") > 0 && low ~ /let[[:space:]]+_[[:space:]]*=/) {
        let_stmt = trim(src); let_ln = ln; let_lines = 1
        if (src ~ /;[[:space:]]*$/) fab006_eval(file, let_ln, let_stmt); else let_active = 1
      }
    }
  }
  close(file)
  nscanned++
}
END {
  unused = 0
  for (k = 1; k <= nallow; k++) if (!a_used[k]) {
    unused++
    printf "WARN unused-allowlist %s:%d %s\n", allow_file, a_lineno[k], a_text[k] >> log_file
  }
  printf "SUMMARY files=%d lines=%d errors=%d allowlisted=%d allowlist_entries=%d unused_allowlist=%d bad_allowlist=%d\n", nscanned, nlines, nerr, nallowed, nallow, unused, bad_allow >> log_file
  # machine-readable tail for the shell wrapper
  printf "%d %d %d %d %d %d\n", nscanned, nlines, nerr, nallowed, unused, bad_allow > "/dev/stderr"
  for (r in per_rule) printf "RULE %s %d\n", r, per_rule[r] > "/dev/stderr"
  for (f in per_file) printf "FILE %s %d\n", f, per_file[f] > "/dev/stderr"
}' 2> "$LOG.meta"

END_S="$(date +%s)"
read -r SCANNED LINES ERRS ALLOWED UNUSED BAD < "$LOG.meta" || { echo "lint-no-fabricated-results: internal error (see $LOG)" >&2; exit 2; }

echo "lint-no-fabricated-results: scanned $SCANNED files / $LINES lines in $((END_S - START_S))s; errors=$ERRS allowlisted=$ALLOWED unused-allowlist=$UNUSED"
if [ "$ERRS" -gt 0 ]; then
  printf '  by rule: '
  grep '^RULE ' "$LOG.meta" | sort -k2 | awk '{printf "%s=%s ", $2, $3}'
  echo
  printf '  top files: '
  grep '^FILE ' "$LOG.meta" | sort -k3,3nr -k2 | head -5 | awk '{printf "%s(%s) ", $2, $3}'
  echo
fi
[ "$UNUSED" -gt 0 ] && echo "  WARN: $UNUSED unused allowlist entr(y/ies) — prune them (grep '^WARN' in log)"
rm -f "$LOG.meta"
echo "  log: $LOG   (grep '^ERROR' for findings: ERROR <rule> <file:line> <reason> | <source>)"

if [ "$BAD" -gt 0 ]; then
  echo "  allowlist format errors: $BAD (grep '^ALLOWLIST-FORMAT' in log)" >&2
  exit 2
fi
[ "$ERRS" -gt 0 ] && exit 1
exit 0
