#!/usr/bin/env python3
"""Fail when a built binary embeds build-host paths.

Usage:
    python3 -I scripts/check-binary-host-paths.py <binary> [<binary> ...]
    python3 -I scripts/check-binary-host-paths.py --self-test

The scan reads every printable ASCII run of 4 or more bytes in the whole file (the same set
`strings -a -n 4` prints, without depending on which `strings` the host has) and fails on:

- a home directory path of any user (`/Users/<name>/`, `/home/<name>/`), which is what an
  unremapped `$CARGO_HOME` or checkout path looks like on a developer Mac or a CI runner;
- a path on a named external volume (`/Volumes/<name>/`).

Release builds remap the checkout and `$CARGO_HOME` with `--remap-path-prefix`, so a hit means
a path escaped the remap. When `scripts/export-oss.py` sits next to this file, its internal-name
and host-path rules are applied too; that file is not part of the public tree, so a public
checkout runs the generic rules only and says so.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import importlib.util
from pathlib import Path
import re
import tempfile

PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")

# Verified false positives in xcloom's own strings, excluded as narrowly as possible:
# - `/Users/me/...` is the placeholder user in example error messages (provisioning cache,
#   DiagnosticReports, DerivedData); no build host has a user named `me`.
# - `/Volumes/*` in `sim flow --record` help text and a bare `/Volumes/` prefix in the repro path
#   scrubber name the volume root, not a volume; a leaked path has a volume name and a `/` after it.
GENERIC_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("home-path", re.compile(r"/(?:Users|home)/(?!me/)[A-Za-z0-9._-]+/")),
    ("volume-path", re.compile(r"/Volumes/[^/\s*`'\"<>]+/")),
)


def load_private_rules(script_dir: Path) -> list[tuple[str, object]]:
    """Return `(label, matcher)` pairs from export-oss.py when it is present next to this file."""
    exporter = script_dir / "export-oss.py"
    if not exporter.is_file():
        return []
    spec = importlib.util.spec_from_file_location("_xcloom_export_oss_rules", exporter)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {exporter}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return [
        ("internal-name", mod.find_binary_internal_name_matches),
        ("host-path", mod.find_host_path_matches),
    ]


def _context(text: str, token: str) -> str:
    at = text.lower().find(token.lower().removeprefix("id:"))
    at = max(at, 0)
    return text[max(0, at - 60) : at + len(token) + 60]


def scan_bytes(data: bytes, private_rules: list[tuple[str, object]]) -> tuple[int, list[str]]:
    """Return (printable runs inspected, findings with the matched text and its context)."""
    runs = 0
    findings: list[str] = []
    for m in PRINTABLE_RUN_RE.finditer(data):
        runs += 1
        text = m.group(0).decode("ascii")
        hits: list[tuple[str, str]] = []
        for label, rule in GENERIC_RULES:
            hits.extend((label, hit.group(0)) for hit in rule.finditer(text))
        for label, matcher in private_rules:
            hits.extend((label, tok) for tok in matcher(text))
        for label, tok in hits:
            findings.append(f"offset 0x{m.start():x}: {label}: {tok!r} in {_context(text, tok)!r}")
    return runs, findings


def check_files(paths: list[Path], private_rules: list[tuple[str, object]]) -> int:
    failed = False
    total_bytes = 0
    total_runs = 0
    for path in paths:
        data = path.read_bytes()
        runs, findings = scan_bytes(data, private_rules)
        total_bytes += len(data)
        total_runs += runs
        print(f"{path}: {len(data)} bytes, {runs} printable runs, {len(findings)} finding(s)")
        if runs == 0:
            print(f"ERROR: {path}: no printable runs inspected", file=sys.stderr)
            failed = True
        for f in findings:
            print(f"ERROR: {path}: {f}", file=sys.stderr)
        failed = failed or bool(findings)
    print(
        f"check-binary-host-paths: {'FAIL' if failed else 'PASS'} "
        f"({len(paths)} binaries, {total_bytes} bytes, {total_runs} printable runs)"
    )
    return 1 if failed or not paths else 0


def self_test(private_rules: list[tuple[str, object]]) -> int:
    """Each case must produce the expected verdict; returns non-zero on any mismatch."""
    filler = b"\x00\x01\x02" * 64
    cases: list[tuple[str, bytes, bool]] = [
        ("clean", filler + b"/src/crates/xcloom-cli/src/main.rs\x00/cargo/registry/src/x\x00", True),
        ("mac home", filler + b"\x00/" + b"Users/someone/.cargo/registry/src/foo.rs\x00", False),
        ("linux home", filler + b"\x00/" + b"home/ciuser/work/x/src/lib.rs\x00", False),
        ("volume", filler + b"\x00/" + b"Volumes" + b"/Data/build/src/lib.rs\x00", False),
        ("no strings", filler, False),
        (
            "own example paths",
            filler + b"\x00lock '/Users/me/.cache/x' staged off `/Volumes/*` //Users//home//Volumes/App.app\x00",
            True,
        ),
    ]
    mismatches = 0
    with tempfile.TemporaryDirectory() as td:
        for name, data, should_pass in cases:
            path = Path(td) / name.replace(" ", "-")
            path.write_bytes(data)
            rc = check_files([path], private_rules)
            if (rc == 0) != should_pass:
                print(f"SELF-TEST MISMATCH: case {name!r} expected {'pass' if should_pass else 'fail'}")
                mismatches += 1
    print(f"self-test: {len(cases)} cases, {mismatches} mismatch(es)")
    return 1 if mismatches else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("binaries", nargs="*", type=Path)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    private_rules = load_private_rules(Path(__file__).resolve().parent)
    print(
        "rules: generic home/volume paths"
        + (" + export-oss.py internal-name and host-path rules" if private_rules else " (export-oss.py not present)")
    )
    if args.self_test:
        return self_test(private_rules)
    if not args.binaries:
        ap.error("pass at least one binary (or --self-test)")
    missing = [p for p in args.binaries if not p.is_file()]
    if missing:
        for p in missing:
            print(f"ERROR: {p}: not a file", file=sys.stderr)
        return 1
    return check_files(args.binaries, private_rules)


if __name__ == "__main__":
    sys.exit(main())
