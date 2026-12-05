#!/usr/bin/env python3
"""Render a release-ready Homebrew Formula/xcloom.rb from packaging/homebrew/xcloom.rb
and artifacts/checksums.txt, verifying all four platform SHA-256 placeholders are replaced
and (optionally) checking Ruby syntax via `ruby -c`.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REQUIRED_TARGETS: tuple[tuple[str, str], ...] = (
    ("xcloom-aarch64-apple-darwin.tar.gz", "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"),
    ("xcloom-x86_64-apple-darwin.tar.gz", "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"),
    ("xcloom-aarch64-unknown-linux-gnu.tar.gz", "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_GNU"),
    ("xcloom-x86_64-unknown-linux-gnu.tar.gz", "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_GNU"),
)

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_LINE_RE = re.compile(r'^(\s*version\s+)"[^"]+"(\s*)$', re.MULTILINE)


def normalize_version(raw: str) -> str:
    ver = raw.strip()
    if ver.startswith("v"):
        ver = ver[1:]
    if not SEMVER_RE.match(ver):
        raise ValueError(f"invalid release version '{raw}': expected semver like v0.10.0 or 0.10.0")
    return ver


def parse_checksums(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise ValueError(f"checksums line {idx} is malformed: {raw_line!r}")
        digest = parts[0].lower()
        filename = parts[-1].lstrip("*")
        filename = Path(filename).name
        if not SHA256_RE.match(digest):
            raise ValueError(f"checksums line {idx} has invalid SHA-256 '{parts[0]}' for {filename}")
        if filename in parsed and parsed[filename] != digest:
            raise ValueError(f"conflicting checksums for {filename}")
        parsed[filename] = digest
    return parsed


def strip_template_header_comments(text: str, version: str) -> str:
    lines = text.splitlines(keepends=True)
    idx = 0
    while idx < len(lines) and (lines[idx].lstrip().startswith("#") or not lines[idx].strip()):
        idx += 1
    body = "".join(lines[idx:])
    return f"# Homebrew formula for XCLoom v{version}.\n\n{body}"


def render_formula(template_text: str, checksums_text: str, raw_version: str) -> str:
    version = normalize_version(raw_version)
    checksums = parse_checksums(checksums_text)

    rendered = strip_template_header_comments(template_text, version)
    rendered, version_subs = VERSION_LINE_RE.subn(rf'\g<1>"{version}"\g<2>', rendered)
    if version_subs != 1:
        raise ValueError(
            f"expected exactly 1 `version \"...\"` line in formula template, found {version_subs}"
        )

    missing_archives: list[str] = []
    missing_placeholders: list[str] = []
    for archive_name, placeholder in REQUIRED_TARGETS:
        digest = checksums.get(archive_name)
        if digest is None:
            missing_archives.append(archive_name)
            continue
        if placeholder not in rendered:
            missing_placeholders.append(placeholder)
            continue
        rendered = rendered.replace(placeholder, digest)

    if missing_archives:
        raise ValueError(
            "missing required release archive(s) in checksums.txt: " + ", ".join(missing_archives)
        )
    if missing_placeholders:
        raise ValueError(
            "missing required placeholder(s) in formula template: "
            + ", ".join(missing_placeholders)
        )

    leftover = re.findall(r"REPLACE_WITH_SHA256_[A-Z0-9_]*", rendered)
    if leftover:
        raise ValueError("unreplaced SHA-256 placeholder(s) remain: " + ", ".join(sorted(set(leftover))))

    return rendered


def verify_ruby_syntax(formula_path: Path) -> None:
    proc = subprocess.run(
        ["ruby", "-c", str(formula_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"ruby -c syntax check failed for {formula_path}: {detail}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render Homebrew Formula/xcloom.rb from release checksums.")
    ap.add_argument("--template", required=True, type=Path, help="Path to packaging/homebrew/xcloom.rb")
    ap.add_argument("--checksums", required=True, type=Path, help="Path to artifacts/checksums.txt")
    ap.add_argument("--version", required=True, help="Release tag or semver (e.g. v0.10.0)")
    ap.add_argument("--output", required=True, type=Path, help="Output path (e.g. Formula/xcloom.rb)")
    ap.add_argument(
        "--check-ruby",
        action="store_true",
        help="Run `ruby -c` on the rendered formula to verify syntax",
    )
    args = ap.parse_args(argv)

    rendered = render_formula(
        args.template.read_text(encoding="utf-8"),
        args.checksums.read_text(encoding="utf-8"),
        args.version,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")

    if args.check_ruby:
        verify_ruby_syntax(args.output)

    print(f"Rendered {args.output} for xcloom v{normalize_version(args.version)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
