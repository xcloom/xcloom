#!/usr/bin/env python3
"""Enforce a maximum line count on non-test Rust source files under crates/*/.

    python3 -I scripts/lint-file-size.py [--root DIR] [--max-lines N]

Every non-test `.rs` file in the workspace (under `crates/*/src/`, `crates/*/build.rs`, custom
`[package] build` / `[lib]` / `[[bin]]` targets in `Cargo.toml`, and any non-test `#[path = "..."]`
modules referenced from crate roots even outside `src/`) must stay below `--max-lines` (default
3500). Test-only files are discovered by walking each crate's `mod` graph from its roots: a file
is excluded only when reached strictly via `#[cfg(...test...)] mod ...;` (failing closed on
`not(...)` and `any(...)`, including `cfg(any(test, feature = "test-support"))` which compiles in
non-test feature builds) or when it lives under a crate-level `tests/`, `benches/`, or `examples/`
directory and is not reached by any non-test `mod` edge. Filename suffixes alone never exempt a
file, and inspecting zero files fails closed.

Pre-existing oversized files in crates scheduled for parallel/later modularization tracks
are capped at their current line count via TEMPORARY_ALLOWLIST so they cannot grow further
before being split. All 25 workspace crates in ZERO_ALLOWLIST_CRATES are forbidden from
appearing in TEMPORARY_ALLOWLIST.
"""

import argparse
import os
import re
import sys
import tomllib
from collections import deque
from pathlib import Path

DEFAULT_MAX_LINES = 3500

# Crates that have completed modularization and must never hold allowlist entries.
ZERO_ALLOWLIST_CRATES = (
    "xcloom-asc",
    "xcloom-branches",
    "xcloom-canvas",
    "xcloom-car",
    "xcloom-cas",
    "xcloom-cli",
    "xcloom-cluster",
    "xcloom-core",
    "xcloom-direct",
    "xcloom-edge-relay",
    "xcloom-feel",
    "xcloom-frameworks",
    "xcloom-license",
    "xcloom-linux",
    "xcloom-merge",
    "xcloom-pack",
    "xcloom-repro",
    "xcloom-sandbox",
    "xcloom-server",
    "xcloom-sign",
    "xcloom-sim",
    "xcloom-sym",
    "xcloom-test-support",
    "xcloom-worker",
    "xcloom-xray",
)

# Temporary per-file ceilings for non-owned crates undergoing or awaiting modularization.
# Format: repo-relative POSIX path -> (ceiling_lines, tracking_note).
# Remove entries as each track splits the file below DEFAULT_MAX_LINES.
TEMPORARY_ALLOWLIST: dict[str, tuple[int, str]] = {}

# Single canonical lexer for Rust comments, raw/normal/byte/C strings, and char literals.
RUST_NON_CODE = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r'|(?<![A-Za-z0-9_])[bc]?r(#*)".*?"\1'
    r'|(?<![A-Za-z0-9_])[bc]?"(?:\\.|[^"\\])*"'
    r"|(?<![A-Za-z0-9_])b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\}|.)|[^'\\\n])'",
    re.S,
)
TEST_CFG_TOKEN = re.compile(r"\btest\b")
NOT_CFG_CALL = re.compile(r"\bnot\s*\(")
ANY_CFG_CALL = re.compile(r"\bany\s*\(")
ALLOWED_ANY_TEST_CFG = re.compile(
    r'^any\s*\(\s*(?:test\s*,\s*feature\s*=\s*"test-support"|feature\s*=\s*"test-support"\s*,\s*test)\s*,?\s*\)$'
)
MOD_DECL_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*([;{])")
PATH_ATTR_RE = re.compile(r'^\s*path\s*=\s*"([^"]+)"\s*$')
CFG_ATTR_RE = re.compile(r"^\s*cfg\s*\((.*)\)\s*$", re.S)
CARGO_TARGET_PATH_RE = re.compile(r'(?m)^\s*path\s*=\s*"([^"]+)"')


def _consume_nested_block_comment(raw: str, start: int) -> int:
    """Return index right after the matching `*/` for a Rust block comment starting at `start`."""
    depth = 1
    i = start + 2
    n = len(raw)
    while i < n and depth > 0:
        next_open = raw.find("/*", i)
        next_close = raw.find("*/", i)
        if next_close == -1:
            return n
        if next_open != -1 and next_open < next_close:
            depth += 1
            i = next_open + 2
        else:
            depth -= 1
            i = next_close + 2
    return i


def _iter_rust_non_code_spans(raw: str):
    """Yield `(start, end)` spans for Rust comments, strings, raw strings, and char literals."""
    pos = 0
    n = len(raw)
    while pos < n:
        m = RUST_NON_CODE.search(raw, pos)
        if not m:
            break
        start = m.start()
        end = _consume_nested_block_comment(raw, start) if m.group(0) == "/*" else m.end()
        yield start, end
        pos = end


def _mask_rust_non_code(raw: str, *, preserve_len: bool = True) -> str:
    """Replace comments, strings, and char literals while preserving `\\n` counts."""
    out = []
    pos = 0
    for start, end in _iter_rust_non_code_spans(raw):
        if start > pos:
            out.append(raw[pos:start])
        seg = raw[start:end]
        if preserve_len:
            out.append(
                "".join("\n" if ch == "\n" else " " for ch in seg)
                if "\n" in seg
                else " " * len(seg)
            )
        else:
            nl = seg.count("\n")
            out.append("\n" * nl if nl else " ")
        pos = end
    if pos < len(raw):
        out.append(raw[pos:])
    return "".join(out)


def _strip_comments_for_cfg(raw_expr: str) -> str:
    out = []
    pos = 0
    for start, end in _iter_rust_non_code_spans(raw_expr):
        if not raw_expr.startswith(("//", "/*"), start):
            continue
        if start > pos:
            out.append(raw_expr[pos:start])
        out.append(" ")
        pos = end
    if pos < len(raw_expr):
        out.append(raw_expr[pos:])
    return "".join(out).strip()


def _is_test_cfg_expr(
    raw_expr: str,
    masked_expr: str,
    *,
    allow_test_support: bool = False,
) -> bool:
    """True when `cfg(...)` is strictly test-only; fails closed on `not(...)` and `any(...)`.

    By default (`allow_test_support=False`), `cfg(any(test, feature = "test-support"))` is NOT
    treated as test-only because `feature = "test-support"` compiles in non-test builds. Callers
    that have separately proved `test-support` is unreachable from non-test Cargo targets/features
    for a crate may pass `allow_test_support=True`.
    """
    if NOT_CFG_CALL.search(masked_expr):
        return False
    if ANY_CFG_CALL.search(masked_expr):
        if not allow_test_support:
            return False
        return bool(ALLOWED_ANY_TEST_CFG.match(_strip_comments_for_cfg(raw_expr)))
    return bool(TEST_CFG_TOKEN.search(masked_expr))


def _scan_file_mod_edges(
    rs_path: Path,
    search_dir: Path,
    attr_base_dir: Path,
    inherited_test: bool,
    *,
    allow_test_support: bool = False,
) -> list[tuple[Path, Path, Path, bool]]:
    """Parse `mod` declarations in `rs_path`, returning `(child_path, child_search_dir, child_attr_base, is_test)`."""
    raw = rs_path.read_text(encoding="utf-8", errors="replace")
    if "mod" not in raw:
        return []
    masked = _mask_rust_non_code(raw, preserve_len=True)
    n = len(raw)

    # Stack entries: (brace_depth_of_mod_body, search_dir, attr_base_dir, is_test)
    stack: list[tuple[int, Path, Path, bool]] = [(0, search_dir, attr_base_dir, inherited_test)]
    edges: list[tuple[Path, Path, Path, bool]] = []
    brace_depth = 0
    pending_test = False
    pending_path: str | None = None
    i = 0

    while i < n:
        ch = masked[i]
        if ch in " \t\r\n":
            i += 1
            continue
        # Outer attribute `#[...]` or inner attribute `#![...]`
        if ch == "#" and i + 1 < n and masked[i + 1] in "[!":
            is_inner = masked[i + 1] == "!"
            open_pos = i + 2 if is_inner else i + 1
            if open_pos >= n or masked[open_pos] != "[":
                i += 1
                continue
            depth = 1
            j = open_pos + 1
            while j < n and depth > 0:
                if masked[j] == "[":
                    depth += 1
                elif masked[j] == "]":
                    depth -= 1
                j += 1
            if not is_inner and brace_depth == stack[-1][0]:
                raw_inner = raw[open_pos + 1 : j - 1]
                masked_inner = masked[open_pos + 1 : j - 1]
                cm = CFG_ATTR_RE.match(masked_inner)
                if cm:
                    cstart, cend = cm.start(1), cm.end(1)
                    if _is_test_cfg_expr(
                        raw_inner[cstart:cend],
                        masked_inner[cstart:cend],
                        allow_test_support=allow_test_support,
                    ):
                        pending_test = True
                pm = PATH_ATTR_RE.match(raw_inner.strip())
                if pm:
                    pending_path = pm.group(1)
            i = j
            continue
        if ch == "{":
            brace_depth += 1
            pending_test = False
            pending_path = None
            i += 1
            continue
        if ch == "}":
            brace_depth -= 1
            while len(stack) > 1 and brace_depth < stack[-1][0]:
                stack.pop()
            pending_test = False
            pending_path = None
            i += 1
            continue
        if brace_depth == stack[-1][0]:
            m = MOD_DECL_RE.match(masked, i)
            if m:
                mod_name = m.group(1)
                delim = m.group(2)
                _, cur_dir, cur_attr_base, cur_test = stack[-1]
                edge_test = cur_test or pending_test
                if delim == ";":
                    if pending_path is not None:
                        candidates = (cur_attr_base / pending_path, cur_dir / pending_path)
                        for cand in candidates:
                            resolved = cand.resolve()
                            if resolved.is_file():
                                edges.append((resolved, resolved.parent, resolved.parent, edge_test))
                                break
                    else:
                        c1 = (cur_dir / f"{mod_name}.rs").resolve()
                        c2 = (cur_dir / mod_name / "mod.rs").resolve()
                        if c1.is_file():
                            edges.append((c1, c1.parent / mod_name, c1.parent, edge_test))
                        elif c2.is_file():
                            edges.append((c2, c2.parent, c2.parent, edge_test))
                    pending_test = False
                    pending_path = None
                    i = m.end()
                    continue
                brace_depth += 1
                if pending_path is not None:
                    next_dir = (cur_attr_base / pending_path).resolve()
                else:
                    next_dir = cur_dir / mod_name
                stack.append((brace_depth, next_dir, next_dir, edge_test))
                pending_test = False
                pending_path = None
                i = m.end()
                continue
        if ch.isalnum() or ch == "_":
            while i < n and (masked[i].isalnum() or masked[i] == "_"):
                i += 1
            pending_test = False
            pending_path = None
        else:
            if ch in ";()":
                pending_test = False
                pending_path = None
            i += 1

    return edges


def _crate_root_files(crate_dir: Path) -> list[Path]:
    """Return non-test crate root `.rs` files under `crates/<name>/` (src roots, build.rs, and
    `[package] build`, `[lib]`, `[[bin]]` targets declared in `Cargo.toml`)."""
    crate_resolved = crate_dir.resolve()
    crate_prefix = str(crate_resolved) + os.sep
    roots: list[Path] = []
    seen: set[Path] = set()

    def add_root(candidate: Path) -> None:
        if not candidate.is_file():
            return
        resolved = candidate.resolve()
        if resolved not in seen and str(resolved).startswith(crate_prefix):
            seen.add(resolved)
            roots.append(resolved)

    src_dir = crate_dir / "src"
    if src_dir.is_dir():
        add_root(src_dir / "lib.rs")
        add_root(src_dir / "main.rs")
        bin_dir = src_dir / "bin"
        if bin_dir.is_dir():
            for b in sorted(bin_dir.glob("*.rs")):
                add_root(b)
            for b in sorted(bin_dir.glob("*/main.rs")):
                add_root(b)

    add_root(crate_dir / "build.rs")

    cargo_toml = crate_dir / "Cargo.toml"
    if cargo_toml.is_file():
        text = cargo_toml.read_text(encoding="utf-8", errors="replace")
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            pkg = parsed.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("build"), str):
                add_root(crate_dir / pkg["build"])
            lib = parsed.get("lib")
            if isinstance(lib, dict) and isinstance(lib.get("path"), str):
                add_root(crate_dir / lib["path"])
            bins = parsed.get("bin")
            if isinstance(bins, list):
                for entry in bins:
                    if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                        add_root(crate_dir / entry["path"])
        elif src_dir.is_dir():
            src_prefix = str(src_dir.resolve()) + os.sep
            for m in CARGO_TARGET_PATH_RE.finditer(text):
                cand = (crate_dir / m.group(1)).resolve()
                if str(cand).startswith(src_prefix):
                    add_root(cand)
    return roots


def crates_with_non_test_feature_exposure(
    root: Path,
    feature_name: str = "test-support",
) -> set[str]:
    """Return crate names whose `feature_name` is reachable from non-test Cargo targets or features.

    A crate is exposed if any workspace `Cargo.toml` enables `feature_name` via:
    - `[workspace.dependencies]`
    - `[dependencies]` / `[build-dependencies]` (including `[target.*.dependencies]`)
    - any `[features]` entry other than `feature_name` itself or `oracle-tests` (transitively).
    """
    root_resolved = root.resolve()
    exposed: set[str] = set()
    test_only_features = frozenset({feature_name, "oracle-tests"})

    def _scan_dep_table(table: object, rename_map: dict[str, str] | None = None) -> None:
        if not isinstance(table, dict):
            return
        for dep_key, dep_val in table.items():
            if not isinstance(dep_val, dict):
                continue
            pkg_name = dep_val.get("package") if isinstance(dep_val.get("package"), str) else dep_key
            if rename_map is not None:
                rename_map[dep_key] = pkg_name
            feats = dep_val.get("features")
            if isinstance(feats, list) and feature_name in feats:
                exposed.add(pkg_name)

    root_toml = root_resolved / "Cargo.toml"
    if root_toml.is_file():
        try:
            root_parsed = tomllib.loads(root_toml.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            root_parsed = None
        if isinstance(root_parsed, dict):
            ws = root_parsed.get("workspace")
            if isinstance(ws, dict):
                _scan_dep_table(ws.get("dependencies"))

    for cargo_toml in sorted(root_resolved.glob("crates/*/Cargo.toml")):
        try:
            parsed = tomllib.loads(cargo_toml.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        pkg = parsed.get("package")
        crate_name = (
            pkg["name"]
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str)
            else cargo_toml.parent.name
        )
        renames: dict[str, str] = {}
        for sec in ("dependencies", "build-dependencies"):
            _scan_dep_table(parsed.get(sec), renames)
        targets = parsed.get("target")
        if isinstance(targets, dict):
            for cfg_table in targets.values():
                if not isinstance(cfg_table, dict):
                    continue
                for sec in ("dependencies", "build-dependencies"):
                    _scan_dep_table(cfg_table.get(sec), renames)

        features = parsed.get("features")
        if not isinstance(features, dict):
            continue
        for fname in features:
            if fname in test_only_features:
                continue
            seen_feats: set[str] = {fname}
            queue: deque[str] = deque([fname])
            while queue:
                cur = queue.popleft()
                items = features.get(cur)
                if not isinstance(items, list):
                    continue
                for item in items:
                    if not isinstance(item, str):
                        continue
                    if item == feature_name:
                        exposed.add(crate_name)
                    elif "/" in item:
                        dep_part, _, feat_part = item.partition("/")
                        if feat_part == feature_name:
                            dep_key = dep_part.rstrip("?")
                            exposed.add(renames.get(dep_key, dep_key))
                    elif item in features and item not in seen_feats:
                        seen_feats.add(item)
                        queue.append(item)

    return exposed


def _infer_crate_dir(rs_path: Path, root: Path | None) -> Path | None:
    resolved = rs_path.resolve()
    if root is not None:
        try:
            parts = resolved.relative_to(root.resolve()).parts
        except ValueError:
            parts = ()
        if len(parts) >= 3 and parts[0] == "crates":
            return (root.resolve() / "crates" / parts[1])
    parts = resolved.parts
    for idx in range(len(parts) - 2, -1, -1):
        if parts[idx] == "crates" and idx + 1 < len(parts):
            return Path(*parts[: idx + 2])
    return None


def collect_module_graph(
    rs_files: list[Path],
    root: Path | None = None,
    *,
    allow_test_support_crates: set[str] | frozenset[str] = frozenset(),
) -> tuple[set[Path], set[Path]]:
    """Walk each crate's `mod` graph and return `(prod_paths, test_only_paths)`."""
    by_crate: dict[Path, list[Path]] = {}
    for f in rs_files:
        cdir = _infer_crate_dir(f, root)
        if cdir is not None:
            by_crate.setdefault(cdir, []).append(f.resolve())

    prod_reached: set[Path] = set()
    test_reached: set[Path] = set()

    for crate_dir, crate_files in sorted(by_crate.items()):
        allow_ts = crate_dir.name in allow_test_support_crates
        roots = _crate_root_files(crate_dir)
        visited: set[tuple[Path, bool]] = set()
        queue: deque[tuple[Path, Path, Path, bool]] = deque()
        if roots:
            for r in roots:
                queue.append((r, r.parent, r.parent, False))
        else:
            # Synthetic minimal tree without `lib.rs` / `main.rs`: scan declared `mod` edges
            # directly; never exempt files by filename suffix.
            for f in crate_files:
                sdir = f.parent if f.stem in ("lib", "main", "mod") else f.parent / f.stem
                for child, child_sdir, child_attr, child_test in _scan_file_mod_edges(
                    f, sdir, f.parent, False, allow_test_support=allow_ts
                ):
                    queue.append((child, child_sdir, child_attr, child_test))

        while queue:
            fpath, sdir, attr_base, is_test = queue.popleft()
            key = (fpath, is_test)
            if key in visited:
                continue
            visited.add(key)
            if is_test:
                test_reached.add(fpath)
            else:
                prod_reached.add(fpath)
            for child, child_sdir, child_attr, child_test in _scan_file_mod_edges(
                fpath, sdir, attr_base, is_test, allow_test_support=allow_ts
            ):
                queue.append((child, child_sdir, child_attr, child_test))

    return prod_reached, test_reached - prod_reached


def collect_cfg_test_module_paths(
    rs_files: list[Path],
    root: Path | None = None,
    *,
    allow_test_support_crates: set[str] | frozenset[str] = frozenset(),
) -> set[Path]:
    """Return `.rs` paths reached strictly via `#[cfg(...test...)] mod ...;`."""
    _, test_only = collect_module_graph(
        rs_files,
        root=root,
        allow_test_support_crates=allow_test_support_crates,
    )
    return test_only


def collect_non_test_source_files(root: Path) -> list[Path]:
    """Collect all non-test `.rs` files under `crates/*/src/`, `crates/*/build.rs`, Cargo.toml
    non-test targets, and any non-test `#[path = "..."]` modules reached from crate roots."""
    root_resolved = root.resolve()
    initial: set[Path] = set()
    for p in root_resolved.glob("crates/*/src/**/*.rs"):
        if p.is_file():
            initial.add(p.resolve())
    for p in root_resolved.glob("crates/*/build.rs"):
        if p.is_file():
            initial.add(p.resolve())
    crates_dir = root_resolved / "crates"
    if crates_dir.is_dir():
        for crate_dir in sorted(crates_dir.iterdir()):
            if crate_dir.is_dir():
                for root_file in _crate_root_files(crate_dir):
                    initial.add(root_file)

    initial_sorted = sorted(initial)
    prod_reached, test_only = collect_module_graph(initial_sorted, root=root_resolved)
    candidates: set[Path] = set(initial_sorted)
    for reached in prod_reached:
        resolved = reached.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            continue
        if resolved.is_file():
            candidates.add(resolved)

    non_test: list[Path] = []
    for path in sorted(candidates):
        if path in prod_reached:
            non_test.append(path)
            continue
        if is_test_source(path, root_resolved, test_only):
            continue
        non_test.append(path)
    return non_test


def is_test_source(path: Path, root: Path, cfg_test_paths: set[Path]) -> bool:
    resolved = path.resolve()
    if resolved in cfg_test_paths:
        return True
    rel_parts = resolved.relative_to(root.resolve()).parts
    return (
        len(rel_parts) >= 3
        and rel_parts[0] == "crates"
        and rel_parts[2] in ("tests", "benches", "examples")
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check that non-test Rust files under crates/*/ stay under the line limit."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--max-lines",
        type=int,
        default=DEFAULT_MAX_LINES,
        help=f"Strict upper bound on non-test Rust source line count (default: {DEFAULT_MAX_LINES}).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    max_lines = args.max_lines

    errors: list[str] = []
    notes: list[str] = []

    for rel_path in sorted(TEMPORARY_ALLOWLIST):
        for forbidden_crate in ZERO_ALLOWLIST_CRATES:
            prefix = f"crates/{forbidden_crate}/"
            if rel_path.startswith(prefix):
                errors.append(
                    f"ERROR SIZE002 {rel_path}: allowlist entry is forbidden for crate {forbidden_crate}"
                )

    non_test_files = collect_non_test_source_files(root)

    checked = 0
    allowlisted_active = 0
    seen_allowlist: set[str] = set()

    for path in non_test_files:
        checked += 1
        rel = path.relative_to(root).as_posix()
        line_count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())

        if rel in TEMPORARY_ALLOWLIST:
            seen_allowlist.add(rel)
            ceiling, note = TEMPORARY_ALLOWLIST[rel]
            if line_count < max_lines:
                notes.append(
                    f"NOTE SIZE003 {rel}: {line_count} LOC is now < {max_lines}; remove allowlist entry ({note})"
                )
            elif line_count > ceiling:
                errors.append(
                    f"ERROR SIZE001 {rel}:{line_count} exceeds temporary ceiling {ceiling} LOC ({note})"
                )
            else:
                allowlisted_active += 1
            continue

        if line_count >= max_lines:
            errors.append(
                f"ERROR SIZE001 {rel}:{line_count} >= {max_lines} LOC (split file or extract tests)"
            )

    if checked == 0:
        errors.append(
            f"ERROR SIZE000 inspected 0 non-test Rust files under {root}/crates/ (wrong --root?)"
        )

    for rel in sorted(set(TEMPORARY_ALLOWLIST) - seen_allowlist):
        if not (root / rel).exists():
            notes.append(
                f"NOTE SIZE003 {rel}: file no longer exists; remove stale allowlist entry"
            )

    for line in notes:
        print(line)
    for line in errors:
        print(line, file=sys.stderr)

    print(
        f"lint-file-size: checked {checked} non-test Rust files "
        f"(limit < {max_lines} LOC, {allowlisted_active} temporary allowlist entries, "
        f"{len(errors)} violation(s))"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
