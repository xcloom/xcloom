#!/usr/bin/env python3
"""Enforce a maximum line count on non-test Rust source files under crates/*/src/.

    python3 -I scripts/lint-file-size.py [--root DIR] [--max-lines N]

Every non-test `.rs` file in the workspace must stay below `--max-lines` (default 3500).
Test-only files (`tests.rs`, `*_test.rs`, `*_tests.rs`, files under `tests/`, and out-of-line
modules declared with `#[cfg(test)] mod <name>;`) are excluded.

Pre-existing oversized files in crates scheduled for parallel/later modularization tracks
are capped at their current line count via TEMPORARY_ALLOWLIST so they cannot grow further
before being split. `xcloom-cli`, `xcloom-canvas`, and `xcloom-sim` are forbidden from
appearing in TEMPORARY_ALLOWLIST.
"""

import argparse
import re
import sys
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
    "xcloom-core",
    "xcloom-direct",
    "xcloom-edge-relay",
    "xcloom-feel",
    "xcloom-frameworks",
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

CFG_TEST_ATTR_RE = re.compile(r"^\s*#\[cfg\((?:all\()?test[,)]")
MOD_PATH_ATTR_RE = re.compile(r'^\s*#\[path\s*=\s*"([^"]+)"\]')
OUT_OF_LINE_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z0-9_]+)\s*;")


def collect_cfg_test_module_paths(rs_files: list[Path]) -> set[Path]:
    """Find out-of-line module files declared under `#[cfg(test)]` (including `#[path = "..."]`)."""
    test_paths: set[Path] = set()
    for rs_path in rs_files:
        lines = rs_path.read_text(encoding="utf-8", errors="replace").splitlines()
        pending_cfg_test = False
        pending_mod_path: str | None = None
        parent = rs_path.parent
        for line in lines:
            stripped = line.lstrip()
            if stripped.startswith("#["):
                if CFG_TEST_ATTR_RE.match(line):
                    pending_cfg_test = True
                path_match = MOD_PATH_ATTR_RE.match(line)
                if path_match:
                    pending_mod_path = path_match.group(1)
                continue
            if pending_cfg_test:
                mod_match = OUT_OF_LINE_MOD_RE.match(line)
                if mod_match:
                    if pending_mod_path is not None:
                        candidates = ((parent / pending_mod_path),)
                    elif rs_path.stem in ("lib", "main", "mod"):
                        mod_name = mod_match.group(1)
                        candidates = (
                            parent / f"{mod_name}.rs",
                            parent / mod_name / "mod.rs",
                        )
                    else:
                        mod_name = mod_match.group(1)
                        candidates = (
                            parent / rs_path.stem / f"{mod_name}.rs",
                            parent / rs_path.stem / mod_name / "mod.rs",
                        )
                    for candidate in candidates:
                        test_paths.add(candidate.resolve())
            pending_cfg_test = False
            pending_mod_path = None
    return test_paths


def is_test_source(path: Path, root: Path, cfg_test_paths: set[Path]) -> bool:
    if path.resolve() in cfg_test_paths:
        return True
    name = path.name
    if name == "tests.rs" or name.endswith("_test.rs"):
        return True
    return "tests" in path.relative_to(root).parts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check that non-test Rust files under crates/*/src/ stay under the line limit."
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
    args = parser.parse_args()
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

    rs_files = sorted(root.glob("crates/*/src/**/*.rs"))
    cfg_test_paths = collect_cfg_test_module_paths(rs_files)

    checked = 0
    allowlisted_active = 0
    seen_allowlist: set[str] = set()

    for path in rs_files:
        if is_test_source(path, root, cfg_test_paths):
            continue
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
