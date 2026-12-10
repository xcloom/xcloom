#!/usr/bin/env python3
"""XCLoom tiered test entry point (invoked via scripts/test-tier.sh).

  T0  inner loop: `cargo test --workspace` (<= 15 s, in-process tests only)
  T1  pre-commit: `cargo test --workspace --features oracle-tests` (tests judged by real
      tools), then fixture apps x L0-L2 against real xcodebuild/simulator
  T2  nightly: all fixtures x L0-L2 + pinned open-source corpus x L0-L1
  T3  pre-release: L3 device + L4 App Store (explicit env required)
  linux  Linux-host ladder (xcloom linux-build + L1 artifact checks)

See docs/testing.md. Exit codes: 0 pass, 1 fail, 2 not runnable as requested.
"""

from __future__ import annotations

import argparse
from collections import deque
import concurrent.futures as cf
from dataclasses import dataclass
import fnmatch
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import e2e_corpus  # noqa: E402
import e2e_fixtures  # noqa: E402
import e2e_ladder as L  # noqa: E402
from e2e_core import FAIL, PASS, SKIP, Ctx, Level, fmt_secs, render_text, summarize  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
IMPACT = os.path.join(REPO, "tests", "e2e", "impact.json")
KNOWN = os.path.join(REPO, "tests", "e2e", "known-defects.json")
CORPUS = os.path.join(REPO, "tests", "corpus", "corpus.json")
TIER_LEVELS = {"T1": ["L0", "L1", "L2"], "T2": ["L0", "L1", "L2"], "T3": ["L1", "L3", "L4"]}


def die(msg: str, code: int = 2):
    print(f"ERROR {msg}")
    sys.exit(code)


def parse_args(argv):
    p = argparse.ArgumentParser(prog="scripts/test-tier.sh", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("tier", choices=["T0", "T1", "T2", "T3", "linux", "list"])
    p.add_argument("--fast", action="store_true", help="deterministically sample a subset of (app, level) pairs")
    p.add_argument("--seed", type=int, default=int(os.environ.get("XCLOOM_E2E_SEED", "0")))
    p.add_argument("--fraction", type=float, default=0.5, help="share of (app, level) pairs kept by --fast (default 0.5)")
    p.add_argument("--json", action="store_true", help="print the JSON summary instead of the text table")
    p.add_argument("--apps", default="", help="comma-separated app ids (fixtures and/or corpus ids)")
    p.add_argument("--levels", default="", help="comma-separated levels, e.g. L0,L1")
    p.add_argument("--changed-from", default="", help="T1: select apps/levels from files changed since this git ref (tests/e2e/impact.json)")
    p.add_argument("--jobs", type=int, default=int(os.environ.get("XCLOOM_E2E_JOBS", "2")))
    p.add_argument("--work", default=os.environ.get("XCLOOM_E2E_WORK", os.path.join(os.environ.get("TMPDIR", "/tmp").rstrip("/"), "xcloom-e2e")))
    p.add_argument("--xcloom-bin", default=os.environ.get("XCLOOM_BIN", ""))
    p.add_argument("--manifest", default=CORPUS, help="T2 corpus manifest")
    p.add_argument("--self-test", action="store_true", help="T2: use a corpus generated from the local fixtures (file:// repos)")
    p.add_argument("--allow-third-party-code", action="store_true", help="T2: consent to fetch and build third-party repos (runs their scripts)")
    p.add_argument("--corpus-cache", default=os.environ.get("XCLOOM_E2E_CORPUS_CACHE", ""))
    p.add_argument("--no-xcodegen", action="store_true", help="generate every fixture with the built-in .xcodeproj writer")
    p.add_argument("--plan-only", action="store_true", help="print the selected (app, level) plan as JSON and exit without building")
    p.add_argument("--oracle-only", action="store_true", help="T1: run only `cargo test --workspace --features oracle-tests`, not the app ladder")
    return p.parse_args(argv)


# ---------------------------------------------------------------------------


def run_t0(args) -> int:
    env = dict(os.environ)
    t0 = time.monotonic()
    p = subprocess.run(["cargo", "test", "--workspace", "--quiet"], cwd=REPO, env=env, capture_output=True, text=True)
    secs = time.monotonic() - t0
    os.makedirs(args.work, exist_ok=True)
    log = os.path.join(args.work, "t0-cargo-test.log")
    with open(log, "w") as fh:
        fh.write(p.stdout + p.stderr)
    passed = sum(int(x.split()[0]) for x in _grep(p.stdout + p.stderr, r"(\d+) passed"))
    failed = sum(int(x.split()[0]) for x in _grep(p.stdout + p.stderr, r"(\d+) failed"))
    budget = float(os.environ.get("XCLOOM_TEST_BUDGET_SECS", "15.0"))
    ok = p.returncode == 0 and passed > 0 and secs <= budget
    if p.returncode != 0:
        print(f"ERROR T0 cargo-test: exit {p.returncode}, {failed} failed (log: {log})")
    elif passed == 0:
        print(f"ERROR T0 cargo-test: passed=0 tests (fail-closed per XCL-REL-052; log: {log})")
    elif secs > budget:
        print(f"ERROR T0 test-budget: cargo test --workspace took {secs:.1f}s > {budget:.1f}s (re-run once warm; a cold build or a loaded machine also counts here)")
    print(f"TOTAL T0 cargo test --workspace: passed={passed} failed={failed} time={secs:.1f}s (budget 15.0s, warm) | RESULT={'PASS' if ok else 'FAIL'}")
    print(f"logs: {log}")
    return 0 if ok else 1


ORACLE_TESTS_CMD = ["cargo", "test", "--workspace", "--features", "oracle-tests", "--no-fail-fast"]


def _extract_failure_blocks(
    output: str, max_lines: int = 200, per_block_head: int = 10, per_block_tail: int = 30
) -> list[str]:
    """Return bounded libtest `---- <test> stdout|stderr ----` blocks so each failing crate keeps its panic tail."""
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in output.splitlines():
        if line.startswith("---- ") and line.endswith((" stdout ----", " stderr ----")):
            if current is not None:
                blocks.append(current)
            current = [line]
            continue
        if current is not None:
            if line == "failures:" or line.startswith(("test result:", "running ")):
                blocks.append(current)
                current = None
                continue
            current.append(line)
    if current is not None:
        blocks.append(current)

    collected: list[str] = []
    for block in blocks:
        header, body = block[0], block[1:]
        collected.append(header)
        if len(body) > per_block_head + per_block_tail:
            omitted = len(body) - (per_block_head + per_block_tail)
            collected.extend(body[:per_block_head])
            collected.append(f"... ({omitted} middle lines omitted; inspect full log file)")
            collected.extend(body[-per_block_tail:])
        else:
            collected.extend(body)
        collected.append("")
    if len(collected) > max_lines:
        omitted = len(collected) - max_lines
        return collected[:max_lines] + [
            f"... ({omitted} more failure lines truncated; inspect full log file)"
        ]
    return collected


@dataclass(frozen=True)
class OracleTarget:
    package: str
    name: str
    rel_src_path: str
    required_features: tuple[str, ...] = ()

    @property
    def label(self) -> str:
        return f"{self.package}::{self.name} ({self.rel_src_path})"

    @property
    def exe_stem(self) -> str:
        return self.name.replace("-", "_")


@dataclass(frozen=True)
class OracleManifestCheck:
    expected_count: int
    executed_targets: int
    executed_tests: int
    zero_test_targets: tuple[str, ...]
    missing_targets: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.expected_count > 0 and not self.zero_test_targets and not self.missing_targets


_ANY_RUNNING_RE = re.compile(r"^\s*(?:Running\s+\S.*\([^)]+\)\s*$|Doc-tests\s+\S+)")
_INTEGRATION_RUNNING_RE = re.compile(r"^\s*Running\s+(tests/\S+\.rs)\s+\(([^)]+)\)\s*$")
_RUNNING_COUNT_RE = re.compile(r"^running\s+(\d+)\s+tests?$")
_TEST_RESULT_RE = re.compile(
    r"^test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;"
)
_EXE_HASH_SUFFIX_RE = re.compile(r"-[0-9a-fA-F]{8,}$")
_CFG_TOKEN_RE = re.compile(r'\s*(?:([A-Za-z_][A-Za-z0-9_]*)|"([^"]*)"|([(),=]))')
_TEST_ATTR_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)*test(?:\s*\(.*\))?$", re.S)


def _host_os_name(host_os: str | None) -> str:
    return host_os if host_os is not None else platform.system()


def _enabled_features_for_oracle_run(
    packages: list[dict], requested_features: tuple[str, ...] = ("oracle-tests",)
) -> dict[str, set[str]]:
    """Compute workspace-unified enabled features per package under `ORACLE_TESTS_CMD`.

    Propagates `default`, `requested_features`, intra-crate feature edges, `[dependencies]` /
    `[dev-dependencies]` declared feature lists, optional dependency activation (`dep:name` or
    implicit optional dep features), and weak `dep?/feat` feature edges.
    """
    by_name = {pkg["name"]: pkg for pkg in packages}
    # Per package: list of (alias, target_pkg, optional, uses_default_features, dep_features)
    ws_deps: dict[str, list[tuple[str, str, bool, bool, list[str]]]] = {}
    alias_to_pkg: dict[str, dict[str, str]] = {}
    optional_aliases: dict[str, set[str]] = {}
    dep_enabled: dict[str, set[str]] = {}
    enabled: dict[str, set[str]] = {}

    for pkg in packages:
        name = pkg["name"]
        feats = pkg.get("features", {})
        deps_list: list[tuple[str, str, bool, bool, list[str]]] = []
        amap: dict[str, str] = {}
        opt_set: set[str] = set()
        act_deps: set[str] = set()
        for dep in pkg.get("dependencies", []):
            kind = dep.get("kind")
            if kind not in (None, "dev"):
                continue
            dep_pkg = dep.get("name", "")
            alias = dep.get("rename") or dep_pkg
            is_opt = bool(dep.get("optional", False))
            if is_opt:
                opt_set.add(alias)
            else:
                act_deps.add(alias)
            if dep_pkg in by_name:
                amap[alias] = dep_pkg
                deps_list.append(
                    (
                        alias,
                        dep_pkg,
                        is_opt,
                        bool(dep.get("uses_default_features", True)),
                        list(dep.get("features", [])),
                    )
                )
        ws_deps[name] = deps_list
        alias_to_pkg[name] = amap
        optional_aliases[name] = opt_set
        dep_enabled[name] = act_deps

        cur: set[str] = set()
        if "default" in feats:
            cur.add("default")
        for req in requested_features:
            if req in feats:
                cur.add(req)
        enabled[name] = cur

    def add_feat(pkg_name: str, feat: str) -> bool:
        if feat in by_name[pkg_name].get("features", {}) and feat not in enabled[pkg_name]:
            enabled[pkg_name].add(feat)
            return True
        return False

    changed = True
    while changed:
        changed = False
        for pkg in packages:
            name = pkg["name"]
            feats = pkg.get("features", {})
            # 1. Propagate declared features on every currently enabled workspace dependency.
            for alias, target_pkg, _is_opt, uses_default, decl_feats in ws_deps[name]:
                if alias not in dep_enabled[name]:
                    continue
                if uses_default and add_feat(target_pkg, "default"):
                    changed = True
                for df in decl_feats:
                    if add_feat(target_pkg, df):
                        changed = True
            # 2. Expand intra-crate and cross-crate feature edges from active features.
            for active in list(enabled[name]):
                if active in optional_aliases[name] and active not in dep_enabled[name]:
                    dep_enabled[name].add(active)
                    changed = True
                for entry in feats.get(active, []):
                    if entry.startswith("dep:"):
                        dep_alias = entry[4:]
                        if dep_alias not in dep_enabled[name]:
                            dep_enabled[name].add(dep_alias)
                            changed = True
                        continue
                    if "/" in entry:
                        raw_dep, dep_feat = entry.split("/", 1)
                        weak = raw_dep.endswith("?")
                        dep_alias = raw_dep[:-1] if weak else raw_dep
                        if not weak and dep_alias not in dep_enabled[name]:
                            dep_enabled[name].add(dep_alias)
                            changed = True
                        if weak and dep_alias not in dep_enabled[name]:
                            continue
                        target_pkg = alias_to_pkg[name].get(dep_alias)
                        if target_pkg and add_feat(target_pkg, dep_feat):
                            changed = True
                    else:
                        if entry in optional_aliases[name] and entry not in dep_enabled[name]:
                            dep_enabled[name].add(entry)
                            changed = True
                        if add_feat(name, entry):
                            changed = True
    return enabled


def _eval_cfg_expr(expr: str, host_os: str, enabled_features: set[str]) -> bool | None:
    """Tri-state evaluator (`True`, `False`, or `None` for unknown) for Rust `cfg(...)` predicates.

    Unknown predicates stay `None` through `not(...)` (never inverted to `False`) so callers treat
    unknown conditions conservatively as active.
    """
    target_os = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(
        host_os, host_os.lower()
    )
    target_family = (
        "unix"
        if host_os in ("Darwin", "Linux")
        else ("windows" if host_os == "Windows" else None)
    )
    is_unix = host_os in ("Darwin", "Linux")
    is_windows = host_os == "Windows"

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _CFG_TOKEN_RE.match(expr, pos)
        if not m:
            pos += 1
            continue
        if m.group(1) is not None:
            tokens.append(("ident", m.group(1)))
        elif m.group(2) is not None:
            tokens.append(("str", m.group(2)))
        else:
            tokens.append(("punct", m.group(3)))
        pos = m.end()

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_expr() -> bool | None:
        tok = peek()
        if tok is None:
            return None
        if tok[0] != "ident":
            consume()
            return None
        ident = consume()[1]
        nxt = peek()
        if nxt == ("punct", "("):
            consume()
            args: list[bool | None] = []
            while peek() is not None and peek() != ("punct", ")"):
                args.append(parse_expr())
                if peek() == ("punct", ","):
                    consume()
            if peek() == ("punct", ")"):
                consume()
            if ident == "all":
                if any(a is False for a in args):
                    return False
                if all(a is True for a in args):
                    return True
                return None
            if ident == "any":
                if any(a is True for a in args):
                    return True
                if all(a is False for a in args):
                    return False
                return None
            if ident == "not":
                if not args or args[0] is None:
                    return None
                return not args[0]
            return None
        if nxt == ("punct", "="):
            consume()
            val_tok = consume() if peek() is not None else ("str", "")
            val = val_tok[1]
            if ident == "target_os":
                return val == target_os
            if ident == "target_family":
                return None if target_family is None else (val == target_family)
            if ident == "feature":
                return val in enabled_features
            return None
        if ident == "unix":
            return is_unix
        if ident == "windows":
            return is_windows
        return None

    return parse_expr()


def _skip_rust_string_or_comment(src: str, i: int) -> int | None:
    """If `src[i:]` starts a Rust comment, string, raw string, or char literal, return end index."""
    n = len(src)
    ch = src[i]
    # Line comment `//...`
    if ch == "/" and i + 1 < n and src[i + 1] == "/":
        nl = src.find("\n", i + 2)
        return n if nl < 0 else nl + 1
    # Nested block comment `/* ... */`
    if ch == "/" and i + 1 < n and src[i + 1] == "*":
        depth = 1
        j = i + 2
        while j < n and depth > 0:
            if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                depth += 1
                j += 2
            elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                depth -= 1
                j += 2
            else:
                j += 1
        return j
    # Raw string: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
    raw_start: int | None = None
    if ch == "r":
        raw_start = i + 1
    elif ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
        raw_start = i + 2
    if raw_start is not None:
        # Ensure `r`/`br`/`cr` is not the tail of an identifier.
        if i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"):
            j = raw_start
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - raw_start
                closer = '"' + ("#" * hashes)
                end = src.find(closer, j + 1)
                return n if end < 0 else end + len(closer)
    # Byte/C string prefix: `b"..."`, `c"..."`
    if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
        if i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"):
            j = i + 2
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                elif src[j] == '"':
                    return j + 1
                else:
                    j += 1
            return n
    # Normal string `"..."`
    if ch == '"':
        j = i + 1
        while j < n:
            if src[j] == "\\" and j + 1 < n:
                j += 2
            elif src[j] == '"':
                return j + 1
            else:
                j += 1
        return n
    # Byte char literal `b'x'` or char literal `'x'` / `'\n'` (without eating lifetimes `'a`)
    if ch == "b" and i + 1 < n and src[i + 1] == "'":
        if i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"):
            ch_end = _skip_rust_string_or_comment(src, i + 1)
            if ch_end is not None:
                return ch_end
    if ch == "'":
        if i + 2 < n and src[i + 1] == "\\":
            j = i + 2
            if j < n:
                j += 1
            while j < n and src[j] != "'" and src[j] != "\n":
                j += 1
            if j < n and src[j] == "'":
                return j + 1
        elif i + 2 < n and src[i + 1] != "'" and src[i + 1] != "\n" and src[i + 2] == "'":
            return i + 3
    return None


def _extract_bracket_body(src: str, open_bracket: int) -> tuple[str, int] | None:
    """Given `src[open_bracket] == '['`, return `(body_inside_brackets, index_after_close)`."""
    n = len(src)
    depth = 1
    j = open_bracket + 1
    while j < n and depth > 0:
        skipped = _skip_rust_string_or_comment(src, j)
        if skipped is not None:
            j = skipped
            continue
        if src[j] == "[":
            depth += 1
        elif src[j] == "]":
            depth -= 1
            if depth == 0:
                return src[open_bracket + 1 : j], j + 1
        j += 1
    return None


def _cfg_expr_from_attr_body(body: str) -> str | None:
    """If an attribute body is `cfg(...)` (possibly multiline), return the inner expression."""
    s = body.strip()
    if not s.startswith("cfg"):
        return None
    rest = s[3:].lstrip()
    if not rest.startswith("(") or not rest.endswith(")"):
        return None
    return rest[1:-1]


def _scan_rust_cfg_and_tests(src: str) -> tuple[list[str], list[list[str]]]:
    """Lex Rust source (skipping comments and string literals) and return:
    - `crate_inner_cfgs`: leading crate-level `#![cfg(...)]` expressions before the first item.
    - `per_test_cfgs`: for each `#[*test]` function, all `cfg(...)` expressions on enclosing
      `mod` blocks and on the test function itself (handles multiline `#[cfg(...)]` and same-line
      `#[cfg(...)] #[test]`).
    """
    n = len(src)
    i = 0
    in_preamble = True
    crate_inner_cfgs: list[str] = []
    per_test_cfgs: list[list[str]] = []
    scope_cfgs: list[list[str]] = []
    pending_attrs: list[str] = []
    pending_mod_cfgs: list[str] | None = None
    saw_mod_kw = False
    saw_fn_kw = False

    def read_ident(pos: int) -> tuple[str, int]:
        j = pos
        while j < n and (src[j].isalnum() or src[j] == "_"):
            j += 1
        return src[pos:j], j

    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
            continue
        skipped = _skip_rust_string_or_comment(src, i)
        if skipped is not None:
            i = skipped
            continue
        # Inner attribute `#![...]`
        if ch == "#" and i + 2 < n and src[i + 1] == "!" and src[i + 2] == "[":
            extracted = _extract_bracket_body(src, i + 2)
            if extracted is None:
                break
            body, i = extracted
            if in_preamble and not scope_cfgs:
                cfg_expr = _cfg_expr_from_attr_body(body)
                if cfg_expr is not None:
                    crate_inner_cfgs.append(cfg_expr)
            continue
        # Outer attribute `#[...]`
        if ch == "#" and i + 1 < n and src[i + 1] == "[":
            extracted = _extract_bracket_body(src, i + 1)
            if extracted is None:
                break
            body, i = extracted
            pending_attrs.append(body)
            saw_mod_kw = False
            saw_fn_kw = False
            pending_mod_cfgs = None
            continue

        if not scope_cfgs:
            in_preamble = False

        if ch == "{":
            if pending_mod_cfgs is not None:
                scope_cfgs.append(pending_mod_cfgs)
            else:
                scope_cfgs.append([])
            pending_attrs.clear()
            pending_mod_cfgs = None
            saw_mod_kw = False
            saw_fn_kw = False
            i += 1
            continue
        if ch == "}":
            if scope_cfgs:
                scope_cfgs.pop()
            pending_attrs.clear()
            pending_mod_cfgs = None
            saw_mod_kw = False
            saw_fn_kw = False
            i += 1
            continue
        if ch == ";":
            pending_attrs.clear()
            pending_mod_cfgs = None
            saw_mod_kw = False
            saw_fn_kw = False
            i += 1
            continue

        if ch.isalpha() or ch == "_":
            ident, i = read_ident(i)
            if ident == "mod" and not saw_fn_kw:
                saw_mod_kw = True
                pending_mod_cfgs = [
                    expr
                    for attr in pending_attrs
                    if (expr := _cfg_expr_from_attr_body(attr)) is not None
                ]
                continue
            if ident == "fn" and not saw_mod_kw:
                saw_fn_kw = True
                if any(_TEST_ATTR_RE.match(attr.strip()) for attr in pending_attrs):
                    all_cfgs: list[str] = []
                    for sc in scope_cfgs:
                        all_cfgs.extend(sc)
                    for attr in pending_attrs:
                        expr = _cfg_expr_from_attr_body(attr)
                        if expr is not None:
                            all_cfgs.append(expr)
                    per_test_cfgs.append(all_cfgs)
                pending_attrs.clear()
                continue
            if saw_mod_kw:
                # Module name right after `mod` — keep `pending_mod_cfgs` until `{` or `;`.
                continue
            if ident in ("pub", "async", "unsafe", "const", "extern", "default"):
                continue
            # Any other item keyword (`struct`, `enum`, `use`, `impl`, `type`, `static`, ...)
            pending_attrs.clear()
            pending_mod_cfgs = None
            saw_mod_kw = False
            saw_fn_kw = False
            continue

        # Visibility parens like `pub(crate)` keep `pending_attrs` intact.
        if ch == "(" and pending_attrs:
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                sk = _skip_rust_string_or_comment(src, j)
                if sk is not None:
                    j = sk
                    continue
                if src[j] == "(":
                    depth += 1
                elif src[j] == ")":
                    depth -= 1
                j += 1
            i = j
            continue

        i += 1

    return crate_inner_cfgs, per_test_cfgs


def _target_active_for_os(src_path: str, host_os: str, enabled_features: set[str]) -> bool:
    """Return False when crate-level `#![cfg(...)]` or all `#[test]` attrs compile out on `host_os`."""
    if not src_path or not os.path.isfile(src_path):
        return True
    try:
        src = Path(src_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True

    crate_inner_cfgs, per_test_cfgs = _scan_rust_cfg_and_tests(src)
    for inner in crate_inner_cfgs:
        if _eval_cfg_expr(inner, host_os, enabled_features) is False:
            return False

    if not per_test_cfgs:
        return True
    return any(
        all(_eval_cfg_expr(c, host_os, enabled_features) is not False for c in cfgs)
        for cfgs in per_test_cfgs
    )


def _discover_expected_oracle_targets(
    repo: str = REPO,
    host_os: str | None = None,
    metadata: dict | None = None,
    requested_features: tuple[str, ...] = ("oracle-tests",),
) -> list[OracleTarget]:
    """Discover every dedicated oracle integration test binary expected under `ORACLE_TESTS_CMD`.

    Includes every workspace integration test target whose `required-features` names `oracle-tests`
    or whose target name / relative source path contains `oracle`, filtered to targets whose
    `required-features` are satisfied by `ORACLE_TESTS_CMD` and whose Rust `cfg(...)` gates compile
    at least one test on `host_os`. (Mixed T0+oracle non-oracle-named binaries run in T0 as well
    and are not tracked as dedicated oracle-only targets.)
    """
    if metadata is None:
        p = subprocess.run(
            ["cargo", "metadata", "--offline", "--no-deps", "--format-version", "1"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(
                f"cargo metadata --offline --no-deps --format-version 1 failed (exit {p.returncode}): "
                f"{p.stderr.strip()}"
            )
        try:
            metadata = json.loads(p.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"failed to parse cargo metadata JSON: {exc}") from exc

    os_name = _host_os_name(host_os)
    member_ids = set(metadata.get("workspace_members", []))
    packages = [
        pkg
        for pkg in metadata.get("packages", [])
        if not member_ids or pkg.get("id") in member_ids
    ]
    enabled_by_pkg = _enabled_features_for_oracle_run(packages, requested_features)

    expected: list[OracleTarget] = []
    for pkg in packages:
        pkg_name = pkg["name"]
        pkg_dir = Path(pkg["manifest_path"]).parent
        enabled_feats = enabled_by_pkg.get(pkg_name, set())
        for target in pkg.get("targets", []):
            if "test" not in target.get("kind", []):
                continue
            src_path = target.get("src_path", "")
            try:
                rel_src = Path(src_path).relative_to(pkg_dir).as_posix()
            except ValueError:
                rel_src = f"tests/{target['name']}.rs"
            req_feats = tuple(target.get("required-features", []))
            is_oracle = (
                "oracle-tests" in req_feats
                or "oracle" in target["name"]
                or "oracle" in rel_src
            )
            if not is_oracle:
                continue
            if any(feat not in enabled_feats for feat in req_feats):
                continue
            if not _target_active_for_os(src_path, os_name, enabled_feats):
                continue
            expected.append(
                OracleTarget(
                    package=pkg_name,
                    name=target["name"],
                    rel_src_path=rel_src,
                    required_features=req_feats,
                )
            )
    expected.sort(key=lambda t: (t.package, t.name))
    return expected


def _exe_stem_from_cargo_path(exe_path: str) -> str:
    base = exe_path.replace("\\", "/").rsplit("/", 1)[-1]
    if base.endswith(".exe"):
        base = base[:-4]
    return _EXE_HASH_SUFFIX_RE.sub("", base)


def _parse_executed_integration_tests(output: str) -> list[tuple[str, str, int | None, int | None]]:
    """Parse `(rel_src_path, exe_stem, listed_count, executed_count)` records from cargo test output."""
    records: list[tuple[str, str, int | None, int | None]] = []
    current: dict[str, object] | None = None

    def flush() -> None:
        nonlocal current
        if current is not None:
            records.append(
                (
                    str(current["rel_src"]),
                    str(current["exe_stem"]),
                    current["listed"],  # type: ignore[arg-type]
                    current["executed"],  # type: ignore[arg-type]
                )
            )
            current = None

    for line in output.splitlines():
        m_int = _INTEGRATION_RUNNING_RE.match(line)
        if m_int:
            flush()
            rel_src = m_int.group(1).replace("\\", "/")
            exe_stem = _exe_stem_from_cargo_path(m_int.group(2).strip())
            current = {
                "rel_src": rel_src,
                "exe_stem": exe_stem,
                "listed": None,
                "executed": None,
            }
            continue
        if _ANY_RUNNING_RE.match(line):
            flush()
            continue
        if current is None:
            continue
        stripped = line.strip()
        if current["listed"] is None:
            m_count = _RUNNING_COUNT_RE.match(stripped)
            if m_count:
                current["listed"] = int(m_count.group(1))
                continue
        m_res = _TEST_RESULT_RE.match(stripped)
        if m_res:
            current["executed"] = int(m_res.group(1)) + int(m_res.group(2))
            flush()

    flush()
    return records


def _verify_oracle_manifest(output: str, expected: list[OracleTarget]) -> OracleManifestCheck:
    """Require every expected oracle binary to match 1-to-1 in `output` and execute >= 1 test.

    Records are grouped by `(rel_src_path, exe_stem)` and consumed 1-to-1 so duplicate target names
    across crates can never double-count one execution or hide a missing sibling binary. Never
    falls back to `listed` (`running N tests`) when `test result:` is absent, so crashed or
    all-ignored binaries fail closed.
    """
    records = _parse_executed_integration_tests(output)
    exact_pools: dict[tuple[str, str], deque[tuple[str, str, int | None, int | None]]] = {}
    empty_stem_pools: dict[str, deque[tuple[str, str, int | None, int | None]]] = {}
    for rec in records:
        rel_src, exe_stem, _, _ = rec
        if exe_stem:
            exact_pools.setdefault((rel_src, exe_stem), deque()).append(rec)
        else:
            empty_stem_pools.setdefault(rel_src, deque()).append(rec)

    executed_targets = 0
    executed_tests = 0
    zero_test_targets: list[str] = []
    missing_targets: list[str] = []

    for target in expected:
        key = (target.rel_src_path, target.exe_stem)
        pool = exact_pools.get(key)
        if pool:
            rec = pool.popleft()
        else:
            fallback_pool = empty_stem_pools.get(target.rel_src_path)
            if fallback_pool:
                rec = fallback_pool.popleft()
            else:
                missing_targets.append(target.label)
                continue
        executed = rec[3] if rec[3] is not None else 0
        if executed <= 0:
            zero_test_targets.append(target.label)
        else:
            executed_targets += 1
            executed_tests += executed

    return OracleManifestCheck(
        expected_count=len(expected),
        executed_targets=executed_targets,
        executed_tests=executed_tests,
        zero_test_targets=tuple(zero_test_targets),
        missing_targets=tuple(missing_targets),
    )


def run_oracle_tests(args) -> bool:
    """T1 step 1: the workspace tests that use real external tools (swiftc, clang, xcrun,
    codesign, actool, atos, ...) or the built `xcloom` binary as judges. They sit behind the
    `oracle-tests` cargo feature so T0 stays fast; T1 runs them together with every T0 test."""
    os.makedirs(args.work, exist_ok=True)
    log = os.path.join(args.work, "t1-oracle-tests.log")
    cmd = " ".join(ORACLE_TESTS_CMD)
    try:
        expected = _discover_expected_oracle_targets(REPO)
    except RuntimeError as exc:
        print(f"ERROR T1 oracle-tests: failed to build expected oracle manifest: {exc}")
        return False
    if not expected:
        print(
            f"ERROR T1 oracle-tests: expected oracle manifest for {platform.system()} is empty "
            "(fail-closed per XCL-REL-052)"
        )
        return False

    t0 = time.monotonic()
    p = subprocess.run(
        ORACLE_TESTS_CMD,
        cwd=REPO,
        env=dict(os.environ),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    secs = time.monotonic() - t0
    out = p.stdout or ""
    with open(log, "w") as fh:
        fh.write(out)
    passed = sum(int(x.split()[0]) for x in _grep(out, r"(\d+) passed"))
    failed = sum(int(x.split()[0]) for x in _grep(out, r"(\d+) failed"))
    manifest = _verify_oracle_manifest(out, expected)
    ok = p.returncode == 0 and passed > 0 and manifest.ok
    if not ok:
        if p.returncode != 0:
            print(f"ERROR T1 oracle-tests: `{cmd}` exit {p.returncode}, {failed} failed (log: {log})")
        elif passed == 0:
            print(f"ERROR T1 oracle-tests: `{cmd}` passed=0 tests (fail-closed per XCL-REL-052; log: {log})")
        if not manifest.ok:
            print(
                f"ERROR T1 oracle-tests: oracle manifest mismatch: executed "
                f"{manifest.executed_targets}/{manifest.expected_count} expected oracle binaries "
                f"(zero_tests={len(manifest.zero_test_targets)}, missing={len(manifest.missing_targets)}; "
                f"fail-closed per XCL-REL-052; log: {log})"
            )
            for label in manifest.zero_test_targets:
                print(f"ERROR T1 oracle-tests: 0-test oracle binary: {label}")
            for label in manifest.missing_targets:
                print(f"ERROR T1 oracle-tests: missing oracle binary: {label}")
        for line in _grep(out, r"(?m)^test \S+ \.\.\. FAILED$")[:25]:
            print(f"ERROR T1 oracle-tests: {line}")
        details = _extract_failure_blocks(out)
        if details:
            print("--- T1 oracle-tests failure details ---")
            for line in details:
                print(line)
        if not details or failed == 0:
            tail = [line for line in out.splitlines() if line.strip()][-60:]
            if tail:
                print("--- T1 oracle-tests output tail ---")
                for line in tail:
                    print(line)
    print(
        f"TOTAL T1 {cmd}: passed={passed} failed={failed} "
        f"oracle_targets={manifest.executed_targets}/{manifest.expected_count} "
        f"oracle_tests={manifest.executed_tests} "
        f"time={secs:.1f}s | RESULT={'PASS' if ok else 'FAIL'}"
    )
    print(f"logs: {log}")
    return ok


def _grep(text, pattern):
    import re

    return [m.group(0) for m in re.finditer(pattern, text)]


def ensure_xcloom(args) -> str:
    if args.xcloom_bin:
        if not os.access(args.xcloom_bin, os.X_OK):
            die(f"XCLOOM_BIN={args.xcloom_bin} is not executable")
        return os.path.abspath(args.xcloom_bin)
    target = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target"))
    p = subprocess.run(["cargo", "build", "--bin", "xcloom", "--quiet"], cwd=REPO, capture_output=True, text=True)
    if p.returncode != 0:
        die(f"prep cargo-build: `cargo build --bin xcloom` failed: {(p.stderr.strip().splitlines() or ['?'])[-1]}", 1)
    return os.path.join(target, "debug", "xcloom")


def select_by_impact(ref: str) -> tuple[dict, list]:
    """Map changed files to {fixture: set(levels)} using tests/e2e/impact.json."""
    with open(IMPACT) as fh:
        impact = json.load(fh)
    diff = subprocess.run(["git", "diff", "--name-only", ref], cwd=REPO, capture_output=True, text=True)
    if diff.returncode != 0:
        die(f"git diff --name-only {ref} failed: {diff.stderr.strip()}")
    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"], cwd=REPO, capture_output=True, text=True).stdout
    files = sorted(set(diff.stdout.split()) | set(untracked.split()))
    fixtures = [f.name for f in e2e_fixtures.all_fixtures()]
    sel: dict = {}
    why = []
    for f in files:
        rules = []
        parts = f.split("/")
        if len(parts) > 1 and parts[0] == "crates" and parts[1] in impact["crates"]:
            rules.append((f"crate {parts[1]}", impact["crates"][parts[1]]))
        for pat, rule in impact.get("paths", {}).items():
            if fnmatch.fnmatch(f, pat):
                rules.append((f"path {pat}", rule))
        for label, rule in rules:
            apps = fixtures if rule.get("fixtures") == "all" else rule.get("fixtures", [])
            for a in apps:
                sel.setdefault(a, set()).update(rule.get("levels", []))
            why.append(f"{f} -> {label} -> {rule.get('levels', [])} on {rule.get('fixtures')}")
    if not any(sel.values()):
        sel = {"swiftui-basic": {"L0"}}
        why.append("no ladder-relevant change: smoke run swiftui-basic L0")
    return sel, why


def fixture_apps(ctx, use_xcodegen: bool, xcodegen_bin: str) -> list:
    out = []
    for fx in e2e_fixtures.all_fixtures():
        root = os.path.join(ctx.work, "fixtures", fx.name)
        out.append(("fixture", fx, root))
    return out


def prepare_fixture(ctx, fx, root, use_xcodegen, xcodegen_bin, lv: Level) -> L.App | None:
    holder = {}

    @lv.step("generate-project")
    def _(c):
        res = e2e_fixtures.materialize(fx, root, use_xcodegen, xcodegen_bin, log=c.log)
        c.evidence(**res)
        holder["gen"] = res["generator"]

    @lv.step("xcodegen-available")
    def _(c):
        if fx.generator == "xcodegen" and not use_xcodegen:
            c.skip("XcodeGen not installed: fixture generated by the built-in writer, project_generator skip checks not run")

    if "gen" not in holder:
        return None
    return L.App(
        id=fx.name,
        root=root,
        container=["-project", f"{fx.project_name}.xcodeproj"],
        scheme=fx.scheme,
        app_name=fx.app_name,
        expect=fx.expect,
        kind="fixture",
        uses_generator=fx.generator == "xcodegen" and use_xcodegen,
    )


def prepare_corpus(ctx, entry, cache, lv: Level) -> L.App | None:
    holder = {}

    @lv.step("fetch-pinned")
    def _(c):
        holder["root"] = e2e_corpus.fetch_pinned(entry, cache, c.log)
        c.evidence(commit=entry["commit"], root=holder["root"])

    @lv.step("setup", needs=("fetch-pinned",))
    def _(c):
        e2e_corpus.run_setup(entry, holder["root"], c.log)

    if "fetch-pinned" in lv.failed or "setup" in lv.failed:
        return None
    return e2e_corpus.to_app(entry, holder["root"], cache)


def run_ladder(args) -> int:
    on_mac = platform.system() == "Darwin"
    if args.tier in ("T1", "T2", "T3") and not on_mac:
        die(f"{args.tier} needs macOS with Xcode; on Linux use `scripts/test-tier.sh linux`")
    if args.tier == "T2" and not args.self_test and not (args.allow_third_party_code or os.environ.get("XCLOOM_E2E_CORPUS_CONSENT") == "1"):
        die("T2 fetches and builds third-party repos (runs their scripts). Re-run with --allow-third-party-code "
            "(or XCLOOM_E2E_CORPUS_CONSENT=1) on a machine whose owner agreed, or use --self-test.")
    if args.tier == "T3":
        missing = [k for k in (*L.L3_ENV, *L.L4_ENV) if not os.environ.get(k)]
        if missing and not args.levels:
            die("T3 needs " + ", ".join(missing) + " (see docs/testing.md#t3-pre-release); use --levels L3 or L4 to run one half")
    if args.oracle_only and args.tier != "T1":
        die("--oracle-only applies to T1 only")
    if args.tier == "T1" and not args.plan_only:
        if not run_oracle_tests(args):
            print("ERROR T1: oracle tests failed; app ladder not run")
            return 1
        if args.oracle_only:
            return 0

    os.makedirs(args.work, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = os.path.join(args.work, "runs", f"{args.tier}-{stamp}")
    os.makedirs(run_dir, exist_ok=True)
    with open(KNOWN) as fh:
        known = json.load(fh)
    xcloom = ensure_xcloom(args)
    ctx = Ctx(args.tier, args.work, run_dir, xcloom, REPO, known, strict_skips=(args.tier == "T1" and on_mac))

    xcodegen_bin = shutil.which("xcodegen") or ""
    use_xcodegen = bool(xcodegen_bin) and not args.no_xcodegen
    levels = [x for x in args.levels.split(",") if x] or TIER_LEVELS[args.tier]
    wanted_apps = [x for x in args.apps.split(",") if x]

    # plan: list of (kind, payload, levels)
    plan = []
    why = []
    impact_sel = None
    if args.changed_from:
        impact_sel, why = select_by_impact(args.changed_from)
    for kind, fx, root in fixture_apps(ctx, use_xcodegen, xcodegen_bin):
        if wanted_apps and fx.name not in wanted_apps:
            continue
        if args.tier == "T3" and not wanted_apps and fx.name != "swiftui-basic":
            continue
        lv_for = [l for l in levels if impact_sel is None or l in impact_sel.get(fx.name, set())]
        if lv_for:
            plan.append(("fixture", (fx, root), lv_for))
    if args.tier == "T2":
        manifest = e2e_corpus.self_test_manifest(args.work) if args.self_test else args.manifest
        data = e2e_corpus.load_manifest(manifest)
        cache = args.corpus_cache or os.path.join(args.work, "corpus-cache")
        os.makedirs(cache, exist_ok=True)
        for entry in data["apps"]:
            if wanted_apps and entry["id"] not in wanted_apps:
                continue
            lv_for = [l for l in entry.get("levels", ["L0", "L1"]) if l in levels]
            if lv_for:
                plan.append(("corpus", (entry, cache), lv_for))
    if not plan:
        die("nothing selected (check --apps / --levels)")

    if args.fast:
        pairs = [(i, l) for i, (_, _, lvs) in enumerate(plan) for l in lvs]
        k = max(1, math.ceil(len(pairs) * args.fraction))
        keep = set(random.Random(args.seed).sample(pairs, k))
        plan = [(kind, payload, [l for l in lvs if (i, l) in keep]) for i, (kind, payload, lvs) in enumerate(plan)]
        plan = [p for p in plan if p[2]]

    def app_id(item):
        kind, payload, _ = item
        return payload[0].name if kind == "fixture" else payload[0]["id"]

    plan_info = {
        "apps": [app_id(p) for p in plan],
        "levels": levels,
        "pairs": {app_id(p): p[2] for p in plan},
        "fast": args.fast,
        "seed": args.seed,
        "fraction": args.fraction if args.fast else 1.0,
        "impact": why,
        "xcodegen": use_xcodegen,
        "xcloom": xcloom,
    }
    if args.plan_only:
        print(json.dumps(plan_info, indent=2))
        return 0
    sim = L.Simulator(ctx)
    results = []
    t_start = time.monotonic()

    def run_one(item):
        kind, payload, lvs = item
        aid = app_id(item)
        out = []
        prep = Level(ctx, aid, "prep")
        if kind == "fixture":
            app = prepare_fixture(ctx, payload[0], payload[1], use_xcodegen, xcodegen_bin, prep)
        else:
            app = prepare_corpus(ctx, payload[0], payload[1], prep)
        out.append(prep.close())
        for lvl in lvs:
            lv = Level(ctx, aid, lvl)
            if app is None:
                lv.step("prep")(lambda c: c.fail("app preparation failed (see prep log)"))
            elif lvl == "L0":
                L.level_l0(ctx, app, lv)
            elif lvl == "L1":
                L.level_l1(ctx, app, lv)
            elif lvl == "L2":
                L.level_l2(ctx, app, lv, sim)
            elif lvl == "L3":
                L.level_l3(ctx, app, lv)
            elif lvl == "L4":
                L.level_l4(ctx, app, lv)
            out.append(lv.close())
        return out

    try:
        with cf.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            for res in pool.map(run_one, plan):
                results.extend(res)
    finally:
        released = sim.release()
    summary = summarize(ctx, results, time.monotonic() - t_start, plan_info)
    summary["simulator"] = {"udid": sim.udid, "booted_by_run": sim.booted_by_us, "release": released}
    text = render_text(summary)
    with open(os.path.join(run_dir, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    with open(os.path.join(run_dir, "summary.txt"), "w") as fh:
        fh.write(text + "\n")
    print(json.dumps(summary, indent=2) if args.json else text)
    return 0 if summary["result"] == "PASS" else 1


def level_linux(ctx, fx, root, lv: Level) -> None:
    """Linux-host ladder: L0 = `xcloom linux-build` on the real toolchain; L1 = artifact
    checks whose judges exist on Linux (unzip, preflight zero-false-positive, signature
    re-verification, diff-ipa determinism). Apple's own judges (codesign, atos, assetutil)
    are not available there; ship the produced .ipa to a Mac and run T1's L1 on it."""
    sdk = os.environ.get("XCLOOM_E2E_IOS_SDK", "")
    swift_sdk = os.environ.get("XCLOOM_E2E_SWIFT_SDK", "")
    out_a, out_b = (os.path.join(ctx.work, "artifacts", fx.name, n) for n in ("linux-a.ipa", "linux-b.ipa"))
    os.makedirs(os.path.dirname(out_a), exist_ok=True)

    def build(c, out):
        argv = [ctx.xcloom, "linux-build", "--repo", os.path.join(root, f"{fx.project_name}.xcodeproj"), "--out", out,
                "--scheme", fx.scheme, "--work-dir", os.path.join(ctx.work, "linux-work", fx.name)]
        if sdk:
            argv += ["--sdk", sdk]
        if swift_sdk:
            argv += ["--swift-sdk", swift_sdk]
        r = c.run(argv, env=ctx.xcloom_env(True), timeout=3600)
        c.require(r.code == 0 and os.path.isfile(out), f"xcloom linux-build exit {r.code}: {r.tail()}")

    @lv.step("toolchain-env")
    def _(c):
        if not sdk and not swift_sdk:
            c.fail("set XCLOOM_E2E_IOS_SDK (extracted iPhoneOS.sdk, see `xcloom sdk`) or XCLOOM_E2E_SWIFT_SDK (SE-0387 id)")

    @lv.step("linux-build", needs=("toolchain-env",))
    def _(c):
        build(c, out_a)

    @lv.step("linux-build-repeat-diff-ipa-equal", needs=("linux-build",))
    def _(c):
        build(c, out_b)
        r = c.run([ctx.xcloom, "verify", "diff-ipa", out_a, out_b, "--no-codesign", "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail_safe(r.out)
        c.require(rep.get("equivalent") is True, f"two linux-build runs of the same tree differ: {json.dumps(rep.get('mismatches', []))[:300]}")

    @lv.step("unzip-test", needs=("linux-build",))
    def _(c):
        r = c.run(["unzip", "-tq", out_a])
        c.require(r.code == 0, f"unzip -t: {r.tail()}")

    @lv.step("sign-verify-only", needs=("linux-build",))
    def _(c):
        unz = os.path.join(ctx.work, "artifacts", fx.name, "linux-unzipped")
        shutil.rmtree(unz, ignore_errors=True)
        r = c.run(["unzip", "-q", out_a, "-d", unz])
        c.require(r.code == 0, f"unzip: {r.tail()}")
        r = c.run([ctx.xcloom, "sign", "--verify-only", os.path.join(unz, "Payload", f"{fx.app_name}.app"), "--json"], env=ctx.xcloom_env(True))
        c.require(r.code == 0, f"xcloom sign --verify-only rejects linux-build output: {r.tail()}")

    @lv.step("preflight-zero-false-positive", needs=("linux-build",))
    def _(c):
        r = c.run([ctx.xcloom, "preflight", out_a, "--method", "ad-hoc", "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail_safe(r.out)
        errs = [i for i in rep.get("issues", []) if i.get("severity") == "error" and not L.UNSIGNED_ALLOWED.search(i.get("message", ""))]
        c.require(not errs, "preflight errors on linux-build output: " + "; ".join(f"{i['code']} {i['message']}" for i in errs[:3]))


def parse_json_tail_safe(text: str) -> dict:
    from e2e_core import parse_json_tail

    try:
        v = parse_json_tail(text)
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def run_linux(args) -> int:
    if platform.system() != "Linux":
        die("the linux ladder runs on a Linux host with the cross toolchain; see docs/testing.md#linux-ladder")
    os.makedirs(args.work, exist_ok=True)
    run_dir = os.path.join(args.work, "runs", "linux-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(run_dir)
    with open(KNOWN) as fh:
        known = json.load(fh)
    ctx = Ctx("linux", args.work, run_dir, ensure_xcloom(args), REPO, known, strict_skips=True)
    wanted = [x for x in args.apps.split(",") if x] or ["swiftui-basic", "uikit-storyboard"]
    results, t0 = [], time.monotonic()
    for fx in e2e_fixtures.all_fixtures():
        if fx.name not in wanted:
            continue
        root = os.path.join(args.work, "fixtures-linux", fx.name)
        prep = Level(ctx, fx.name, "prep")
        prep.step("generate-project")(lambda c, fx=fx, root=root: e2e_fixtures.materialize(fx, root, use_xcodegen=False, log=c.log))
        results.append(prep.close())
        lv = Level(ctx, fx.name, "L0+L1")
        level_linux(ctx, fx, root, lv)
        results.append(lv.close())
    summary = summarize(ctx, results, time.monotonic() - t0, {"apps": wanted, "levels": ["L0+L1"], "pairs": {}, "fast": False, "seed": 0})
    text = render_text(summary)
    with open(os.path.join(run_dir, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    with open(os.path.join(run_dir, "summary.txt"), "w") as fh:
        fh.write(text + "\n")
    print(json.dumps(summary, indent=2) if args.json else text)
    return 0 if summary["result"] == "PASS" else 1


def list_apps(args) -> int:
    for fx in e2e_fixtures.all_fixtures():
        print(f"fixture  {fx.name:<18} {fx.generator:<9} {','.join(fx.tags)}")
    try:
        data = e2e_corpus.load_manifest(args.manifest)
        for a in data["apps"]:
            print(f"corpus   {a['id']:<18} {a['commit'][:12]} {a['license']:<12} {','.join(a['shapes'])}")
    except (OSError, ValueError) as e:
        print(f"ERROR corpus manifest: {e}")
        return 1
    return 0


def main(argv=None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.tier == "T0":
        return run_t0(args)
    if args.tier == "linux":
        return run_linux(args)
    if args.tier == "list":
        return list_apps(args)
    return run_ladder(args)


if __name__ == "__main__":
    sys.exit(main())
