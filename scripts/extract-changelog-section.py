#!/usr/bin/env python3
"""Print the CHANGELOG.md section of one release, for use as GitHub Release notes.

    python3 -I scripts/extract-changelog-section.py --version v0.10.3 [--changelog CHANGELOG.md] [--out PATH]

Finds the `## [<version>]` heading (a leading `v` on --version is ignored), and writes the lines
up to the next `## ` heading, without the heading itself and without leading or trailing blank
lines. Exits 1 when the section is missing or has no content, so a release never ships with
empty notes.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


class SectionError(ValueError):
    pass


def normalize_version(raw: str) -> str:
    version = raw.strip()
    if version.startswith("v"):
        version = version[1:]
    if not VERSION_RE.match(version):
        raise SectionError(f"not a release version: {raw!r} (expected vX.Y.Z or X.Y.Z)")
    return version


def extract_section(changelog: str, version: str) -> str:
    """Body of the `## [version]` section; raises SectionError when missing or empty."""
    heading = re.compile(rf"^## \[{re.escape(version)}\](?:\s|$)")
    lines = changelog.splitlines()
    start = next((i for i, line in enumerate(lines) if heading.match(line)), None)
    if start is None:
        raise SectionError(f"CHANGELOG.md has no '## [{version}]' section")
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    body = "\n".join(lines[start + 1 : end]).strip("\n")
    if not body.strip():
        raise SectionError(f"CHANGELOG.md section '## [{version}]' is empty")
    return body + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="release tag or version, e.g. v0.10.3")
    parser.add_argument("--changelog", default="CHANGELOG.md", type=Path)
    parser.add_argument("--out", type=Path, help="write the notes here instead of stdout")
    args = parser.parse_args(argv)

    try:
        version = normalize_version(args.version)
        body = extract_section(args.changelog.read_text(encoding="utf-8"), version)
    except (SectionError, OSError) as err:
        print(f"extract-changelog-section: {err}", file=sys.stderr)
        return 1

    if args.out:
        args.out.write_text(body, encoding="utf-8")
        print(
            f"extract-changelog-section: wrote {len(body.splitlines())} lines for {version} to {args.out}",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
